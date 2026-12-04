import json

from fastapi import APIRouter, Depends, HTTPException

from app.core.deps import DB, audit, require
from app.schemas import AlertIn, AlertOut, AlertUpdate
from libs.security.rbac import Role
from libs.storage.models import Alert, User

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    db: DB,
    limit: int = 100,
    status: str | None = None,
    severity: str | None = None,
    user: User = Depends(require(Role.VIEWER)),
):
    q = db.query(Alert).filter_by(tenant_id=user.tenant_id)
    if status:
        q = q.filter_by(status=status)
    if severity:
        q = q.filter_by(severity=severity)
    return q.order_by(Alert.id.desc()).limit(min(limit, 1000)).all()


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, body: AlertUpdate, db: DB, user: User = Depends(require(Role.ANALYST))):
    alert = db.query(Alert).filter_by(id=alert_id, tenant_id=user.tenant_id).first()
    if alert is None:
        raise HTTPException(404, "Alerta não encontrado")
    alert.status = body.status
    audit(db, user, f"alert.{body.status}", str(alert_id))
    db.commit()
    return alert


@router.post("/alerts", response_model=AlertOut, status_code=201)
def create_alert(body: AlertIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    alert = Alert(**body.model_dump(), tenant_id=user.tenant_id)
    db.add(alert)
    audit(db, user, "alert.create", body.title)
    db.commit()
    return alert


@router.get("/detections")
def list_detections(db: DB, limit: int = 100, user: User = Depends(require(Role.VIEWER))):
    """Matches individuais extraídos dos alertas gerados pelo worker."""
    out = []
    alerts = db.query(Alert).filter_by(tenant_id=user.tenant_id).order_by(Alert.id.desc()).limit(min(limit, 1000))
    for alert in alerts:
        try:
            matches = json.loads(alert.details or "[]")
        except json.JSONDecodeError:
            matches = []
        for m in matches:
            out.append({"alert_id": alert.id, "agent_id": alert.agent_id, **m})
    return out
