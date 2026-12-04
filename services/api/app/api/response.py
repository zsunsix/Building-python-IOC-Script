"""Ações de resposta (SOAR) e playbooks.

Fluxo: playbook ou analista cria a ação -> manager aprova (quando exigido) ->
agente busca as pendentes -> executa -> devolve o resultado.
"""

import json
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.core.deps import DB, audit, require
from libs.common.config import get_settings
from libs.security.rbac import Role, has_role
from libs.soar.playbooks import load_playbooks
from libs.storage.models import Agent, Case, ResponseAction, User

router = APIRouter(tags=["response"])

ActionName = Literal["isolate_host", "unisolate_host", "kill_process"]


class ActionIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    action: ActionName
    params: dict[str, Any] = {}
    case_id: int | None = None


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    agent_id: str
    action: str
    params: dict[str, Any]
    status: str
    requested_by: str
    approved_by: str | None
    alert_id: int | None
    case_id: int | None
    result: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, a: ResponseAction) -> "ActionOut":
        data = {c: getattr(a, c) for c in cls.model_fields if c != "params"}
        return cls(**data, params=json.loads(a.params or "{}"))


class ResultIn(BaseModel):
    success: bool
    output: str = Field("", max_length=20000)


def _get(db, action_id: int, user: User) -> ResponseAction:
    a = db.query(ResponseAction).filter_by(id=action_id, tenant_id=user.tenant_id).first()
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ação não encontrada")
    return a


@router.get("/playbooks")
def list_playbooks(user: User = Depends(require(Role.VIEWER))):
    return [
        pb.model_dump()
        for pb in load_playbooks(get_settings().playbooks_dir)
        if pb.tenants is None or user.tenant_id in pb.tenants
    ]


@router.get("/response/actions", response_model=list[ActionOut])
def list_actions(
    db: DB,
    status_: str | None = Query(None, alias="status"),
    agent_id: str | None = None,
    limit: int = 100,
    user: User = Depends(require(Role.VIEWER)),
):
    q = db.query(ResponseAction).filter_by(tenant_id=user.tenant_id)
    if status_:
        q = q.filter_by(status=status_)
    if agent_id:
        q = q.filter_by(agent_id=agent_id)
    return [ActionOut.of(a) for a in q.order_by(ResponseAction.id.desc()).limit(min(limit, 1000))]


@router.post("/response/actions", response_model=ActionOut, status_code=201)
def create_action(body: ActionIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    """Analista pede, manager aprova. Se quem pede já é manager, a ação sai aprovada."""
    if db.query(Agent).filter_by(id=body.agent_id, tenant_id=user.tenant_id).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agente não encontrado neste tenant")
    if body.case_id and db.query(Case).filter_by(id=body.case_id, tenant_id=user.tenant_id).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Caso não encontrado")
    if body.action == "kill_process" and "pid" not in body.params:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "kill_process exige params.pid")
    is_manager = has_role(user.role, Role.MANAGER)
    a = ResponseAction(
        tenant_id=user.tenant_id,
        agent_id=body.agent_id,
        action=body.action,
        params=json.dumps(body.params),
        status="pending" if is_manager else "awaiting_approval",
        requested_by=user.username,
        approved_by=user.username if is_manager else None,
        case_id=body.case_id,
    )
    db.add(a)
    db.flush()
    audit(db, user, f"response.{body.action}", f"{a.id}:{body.agent_id}")
    db.commit()
    return ActionOut.of(a)


@router.post("/response/actions/{action_id}/approve", response_model=ActionOut)
def approve(action_id: int, db: DB, user: User = Depends(require(Role.MANAGER))):
    a = _get(db, action_id, user)
    if a.status != "awaiting_approval":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Ação está em '{a.status}'")
    a.status, a.approved_by = "pending", user.username
    audit(db, user, "response.approve", str(a.id))
    db.commit()
    return ActionOut.of(a)


@router.post("/response/actions/{action_id}/reject", response_model=ActionOut)
def reject(action_id: int, db: DB, user: User = Depends(require(Role.MANAGER))):
    a = _get(db, action_id, user)
    if a.status not in ("awaiting_approval", "pending"):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Ação está em '{a.status}'")
    a.status, a.approved_by = "rejected", user.username
    audit(db, user, "response.reject", str(a.id))
    db.commit()
    return ActionOut.of(a)


@router.get("/response/agent/{agent_id}/pending", response_model=list[ActionOut])
def agent_pending(agent_id: str, db: DB, user: User = Depends(require(Role.ANALYST))):
    """Chamado pelo agente: entrega as ações aprovadas e marca como enviadas."""
    actions = (
        db.query(ResponseAction)
        .filter_by(tenant_id=user.tenant_id, agent_id=agent_id, status="pending")
        .order_by(ResponseAction.id)
        .all()
    )
    for a in actions:
        a.status = "sent"
    db.commit()
    return [ActionOut.of(a) for a in actions]


@router.post("/response/actions/{action_id}/result", response_model=ActionOut)
def action_result(action_id: int, body: ResultIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    a = _get(db, action_id, user)
    if a.status != "sent":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Ação está em '{a.status}'")
    a.status = "done" if body.success else "failed"
    a.result = body.output
    audit(db, user, f"response.{a.status}", str(a.id))
    db.commit()
    return ActionOut.of(a)
