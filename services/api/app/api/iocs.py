from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError

from app.core.deps import DB, audit, require, visible_iocs
from app.schemas import IOCIn, IOCOut
from libs.security.rbac import Role
from libs.storage.models import IOC, User

router = APIRouter(prefix="/iocs", tags=["iocs"])


@router.get("", response_model=list[IOCOut])
def list_iocs(db: DB, limit: int = 100, offset: int = 0, user: User = Depends(require(Role.VIEWER))):
    """IOCs do tenant e IOCs globais (vindos dos feeds, `tenant_id` nulo)."""
    q = db.query(IOC).filter(visible_iocs(user)).order_by(IOC.id)
    return q.offset(offset).limit(min(limit, 1000)).all()


@router.post("", response_model=IOCOut, status_code=201)
def create_ioc(body: IOCIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    value = body.value.strip().lower()
    if db.query(IOC).filter_by(tenant_id=user.tenant_id, type=body.type, value=value).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "IOC já cadastrado")
    ioc = IOC(tenant_id=user.tenant_id, value=value, type=body.type, confidence=body.confidence, source=body.source)
    db.add(ioc)
    audit(db, user, "ioc.create", f"{ioc.type}:{ioc.value}")
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "IOC já cadastrado") from None
    return ioc
