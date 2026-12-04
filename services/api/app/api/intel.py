"""Threat intelligence: status dos feeds, sincronização manual, enriquecimento e scan."""

import hashlib
import json
from dataclasses import asdict
from typing import Literal

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Request, UploadFile, status

from app.core.deps import DB, audit, require, require_superuser, visible_iocs
from libs.common.config import get_settings
from libs.detection.correlation import calculate_risk, severity_for
from libs.detection.yara_engine import MAX_SCAN_BYTES
from libs.intel.sync import build_feeds, sync_all
from libs.intel.virustotal import VirusTotalClient
from libs.schemas.events import Match
from libs.security.rbac import Role
from libs.storage.db import SessionLocal
from libs.storage.models import IOC, Alert, FeedState, User

router = APIRouter(tags=["intel"])


@router.get("/intel/feeds")
def list_feeds(db: DB, _: User = Depends(require(Role.VIEWER))):
    states = {s.name: s for s in db.query(FeedState).all()}
    out = []
    for feed in build_feeds(get_settings()):
        s = states.get(feed.name)
        out.append(
            {
                "name": feed.name,
                "configured": True,
                "last_run": s.last_run if s else None,
                "last_success": s.last_success if s else None,
                "last_count": s.last_count if s else 0,
                "last_error": s.last_error if s else None,
            }
        )
    return out


@router.post("/intel/sync", status_code=202)
def trigger_sync(background: BackgroundTasks, db: DB, user: User = Depends(require_superuser)):
    """Os feeds alimentam IOCs globais (de todos os tenants), por isso só o superusuário sincroniza."""
    feeds = [f.name for f in build_feeds(get_settings())]
    if not feeds:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nenhum feed configurado")
    background.add_task(sync_all, get_settings(), SessionLocal)
    audit(db, user, "intel.sync", ",".join(feeds))
    db.commit()
    return {"feeds": feeds}


def _vt(request: Request) -> VirusTotalClient | None:
    key = get_settings().virustotal_api_key
    if not key:
        return None
    return VirusTotalClient(key, request.app.state.http, request.app.state.cache)


@router.get("/enrich/{ioc_type}/{value}")
def enrich(
    ioc_type: Literal["ip", "domain", "hash"],
    value: str,
    request: Request,
    db: DB,
    user: User = Depends(require(Role.ANALYST)),
):
    vt = _vt(request)
    if vt is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "VIRUSTOTAL_API_KEY não configurada")
    try:
        result = vt.lookup(ioc_type, value)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    known = db.query(IOC).filter(visible_iocs(user)).filter_by(type=ioc_type, value=result.value).first()
    audit(db, user, "intel.enrich", f"{ioc_type}:{result.value}")
    db.commit()
    return {
        **asdict(result),
        "suggested_confidence": result.suggested_confidence,
        "known_ioc": known is not None,
    }


@router.post("/scan")
def scan_sample(
    request: Request,
    db: DB,
    file: UploadFile = File(...),
    user: User = Depends(require(Role.ANALYST)),
):
    """Recebe uma amostra, escaneia com YARA, cruza o SHA-256 com os IOCs e, se houver
    chave, consulta o VirusTotal. Gera alerta quando algo casa."""
    data = file.file.read(MAX_SCAN_BYTES + 1)
    if len(data) > MAX_SCAN_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Arquivo maior que 64 MiB")
    sha256 = hashlib.sha256(data).hexdigest()

    matches: list[Match] = list(request.app.state.yara.scan_bytes(data))
    known = db.query(IOC).filter(visible_iocs(user)).filter_by(type="hash", value=sha256).first()
    if known:
        matches.append(Match(engine="ioc", rule=f"hash:{sha256}", score=known.confidence, detail=known.source))

    vt_result = None
    if (vt := _vt(request)) is not None:
        try:
            vt_result = vt.lookup("hash", sha256)
        except httpx.HTTPError:
            vt_result = None
        if vt_result and vt_result.verdict in ("malicious", "suspicious"):
            matches.append(Match(engine="virustotal", rule=vt_result.verdict, score=vt_result.suggested_confidence))

    risk = calculate_risk(matches)
    alert_id = None
    if matches:
        top = max(matches, key=lambda m: m.score)
        alert = Alert(
            tenant_id=user.tenant_id,
            title=f"SCAN {top.engine.upper()}: {top.rule}"[:256],
            severity=severity_for(risk),
            risk_score=risk,
            details=json.dumps([m.model_dump() for m in matches]),
        )
        db.add(alert)
        db.flush()
        alert_id = alert.id
    audit(db, user, "scan.upload", f"{file.filename}:{sha256}")
    db.commit()
    return {
        "filename": file.filename,
        "sha256": sha256,
        "size": len(data),
        "yara_enabled": request.app.state.yara.enabled,
        "matches": [m.model_dump() for m in matches],
        "risk_score": risk,
        "severity": severity_for(risk),
        "virustotal": asdict(vt_result) if vt_result else None,
        "alert_id": alert_id,
    }
