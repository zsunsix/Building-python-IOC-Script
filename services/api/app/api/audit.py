from fastapi import APIRouter, Depends

from app.core.deps import DB, require
from app.schemas import AuditOut
from libs.security.rbac import Role
from libs.storage.models import AuditLog, User

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=list[AuditOut])
def list_audit(db: DB, limit: int = 200, user: User = Depends(require(Role.MANAGER))):
    q = db.query(AuditLog).filter_by(tenant_id=user.tenant_id)
    return q.order_by(AuditLog.id.desc()).limit(min(limit, 1000)).all()
