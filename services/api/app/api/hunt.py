"""Threat hunting sobre os eventos indexados no OpenSearch (índice por tenant)."""

from datetime import datetime
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError

from app.core.deps import DB, audit, require
from libs.common.config import get_settings
from libs.detection.sigma_engine import SigmaEngine
from libs.hunt.store import EventStore
from libs.schemas.events import RawEvent
from libs.security.rbac import Role
from libs.storage.models import SavedHunt, User

router = APIRouter(prefix="/hunt", tags=["hunt"])
MAX_RESULTS = 500


class QueryIn(BaseModel):
    query: str = Field("*", max_length=4000, description="Sintaxe Lucene, ex.: process:powershell.exe AND host:WS01")
    start: datetime | None = None
    end: datetime | None = None
    size: int = Field(100, ge=1, le=MAX_RESULTS)


class SigmaHuntIn(BaseModel):
    rule: str = Field(min_length=10, max_length=100_000, description="Regra Sigma em YAML")
    start: datetime | None = None
    end: datetime | None = None
    max_events: int = Field(10_000, ge=1, le=100_000)


class SavedIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: Literal["query", "sigma"]
    query: str = Field(min_length=1, max_length=100_000)


class SavedOut(SavedIn):
    model_config = ConfigDict(from_attributes=True)
    id: int
    created_by: str
    created_at: datetime


def get_store(request: Request) -> EventStore:
    url = get_settings().opensearch_url
    if not url:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "OPENSEARCH_URL não configurada")
    return EventStore(url, request.app.state.http)


def run_query(store: EventStore, user: User, body: QueryIn) -> dict:
    try:
        return store.search(user.tenant_id, body.query, body.start, body.end, body.size)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Consulta inválida: {exc}") from None
    except httpx.HTTPError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"OpenSearch: {exc}") from None


def run_sigma(store: EventStore, user: User, body: SigmaHuntIn) -> dict:
    engine = SigmaEngine("/nonexistent")
    if engine.load(body.rule, "hunt") == 0:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Regra Sigma inválida ou não suportada")
    scanned, hits = 0, []
    try:
        for doc in store.scan(user.tenant_id, body.start, body.end, body.max_events):
            scanned += 1
            try:
                event = RawEvent.model_validate(doc)
            except ValueError:
                continue
            if engine.evaluate(event):
                hits.append(doc)
                if len(hits) >= MAX_RESULTS:
                    break
    except httpx.HTTPError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"OpenSearch: {exc}") from None
    return {"rule": engine.rules[0].title, "scanned": scanned, "total": len(hits), "events": hits}


@router.post("/query")
def hunt_query(body: QueryIn, user: User = Depends(require(Role.ANALYST)), store: EventStore = Depends(get_store)):
    return run_query(store, user, body)


@router.post("/sigma")
def hunt_sigma(body: SigmaHuntIn, user: User = Depends(require(Role.ANALYST)), store: EventStore = Depends(get_store)):
    """Roda uma regra Sigma de forma retroativa sobre os eventos guardados."""
    return run_sigma(store, user, body)


@router.get("/saved", response_model=list[SavedOut])
def list_saved(db: DB, user: User = Depends(require(Role.VIEWER))):
    return db.query(SavedHunt).filter_by(tenant_id=user.tenant_id).order_by(SavedHunt.name).all()


@router.post("/saved", response_model=SavedOut, status_code=201)
def save_hunt(body: SavedIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    if body.kind == "sigma" and SigmaEngine("/nonexistent").load(body.query) == 0:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Regra Sigma inválida")
    hunt = SavedHunt(tenant_id=user.tenant_id, created_by=user.username, **body.model_dump())
    db.add(hunt)
    audit(db, user, "hunt.save", body.name)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Já existe uma busca com esse nome") from None
    return hunt


@router.post("/saved/{hunt_id}/run")
def run_saved(
    hunt_id: int,
    db: DB,
    start: datetime | None = None,
    end: datetime | None = None,
    user: User = Depends(require(Role.ANALYST)),
    store: EventStore = Depends(get_store),
):
    hunt = db.query(SavedHunt).filter_by(id=hunt_id, tenant_id=user.tenant_id).first()
    if hunt is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Busca não encontrada")
    if hunt.kind == "sigma":
        return run_sigma(store, user, SigmaHuntIn(rule=hunt.query, start=start, end=end))
    return run_query(store, user, QueryIn(query=hunt.query, start=start, end=end))
