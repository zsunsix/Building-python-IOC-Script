"""Dependências FastAPI: usuário autenticado, RBAC e barramento de eventos."""

from typing import Annotated

import jwt as pyjwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_
from sqlalchemy.orm import Session

from libs.common.config import get_settings
from libs.events.bus import EventBus
from libs.security.jwt import decode_token
from libs.security.rbac import Role, has_role
from libs.storage.db import get_db
from libs.storage.models import IOC, AuditLog, User

bearer = HTTPBearer(auto_error=False)
DB = Annotated[Session, Depends(get_db)]


def current_user(db: DB, creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> User:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Token inválido ou ausente")
    if creds is None:
        raise unauthorized
    try:
        claims = decode_token(creds.credentials, get_settings())
    except pyjwt.PyJWTError:
        raise unauthorized from None
    user = db.query(User).filter_by(username=claims["sub"]).first()
    if user is None:
        raise unauthorized
    return user


def require(role: Role):
    def checker(user: User = Depends(current_user)) -> User:
        if not has_role(user.role, role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requer papel '{role.value}'")
        return user

    return checker


def get_bus(request: Request) -> EventBus:
    return request.app.state.bus


def require_superuser(user: User = Depends(current_user)) -> User:
    if not user.is_superuser:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Requer superusuário da plataforma")
    return user


def audit(db: Session, user: User, action: str, target: str | None = None) -> None:
    db.add(AuditLog(tenant_id=user.tenant_id, user=user.username, action=action, target=target))


def visible_iocs(user: User):
    """IOCs que o tenant enxerga: os próprios e os globais (feeds)."""
    return or_(IOC.tenant_id == user.tenant_id, IOC.tenant_id.is_(None))
