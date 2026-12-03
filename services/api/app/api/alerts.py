import json

from fastapi import APIRouter, Depends

from app.core.deps import DB, audit, require
from app.schemas import AlertIn, AlertOut
from libs.security.rbac import Role
from libs.storage.models import Alert, User

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(db: DB, limit: int = 100, _: User = Depends(require(Role.VIEWER))):
    return db.query(Alert).order_by(Alert.id.desc()).limit(min(limit, 1000)).all()


@router.post("/alerts", response_model=AlertOut, status_code=201)
def create_alert(body: AlertIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    alert = Alert(**body.model_dump())
    db.add(alert)
    audit(db, user.username, "alert.create", body.title)
    db.commit()
    return alert


@router.get("/detections")
def list_detections(db: DB, limit: int = 100, _: User = Depends(require(Role.VIEWER))):
    """Matches individuais extraídos dos alertas gerados pelo worker."""
    out = []
    for alert in db.query(Alert).order_by(Alert.id.desc()).limit(min(limit, 1000)):
        try:
            matches = json.loads(alert.details or "[]")
        except json.JSONDecodeError:
            matches = []
        for m in matches:
            out.append({"alert_id": alert.id, "agent_id": alert.agent_id, **m})
    return out
