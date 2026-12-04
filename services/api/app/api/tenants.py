"""Gestão de tenants (somente superusuário da plataforma)."""

import re

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.deps import DB, audit, require_superuser
from libs.security.passwords import hash_password
from libs.security.rbac import Role
from libs.storage.models import Tenant, User

router = APIRouter(prefix="/tenants", tags=["tenants"])


class TenantIn(BaseModel):
    slug: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=256)
    admin_username: str = Field(min_length=3, max_length=64)
    admin_password: str = Field(min_length=12)

    @field_validator("slug")
    @classmethod
    def slug_format(cls, v: str) -> str:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", v):
            raise ValueError("use letras minúsculas, números e hífen")
        return v


class TenantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    slug: str
    name: str


@router.get("", response_model=list[TenantOut])
def list_tenants(db: DB, _: User = Depends(require_superuser)):
    return db.query(Tenant).order_by(Tenant.id).all()


@router.post("", response_model=TenantOut, status_code=201)
def create_tenant(body: TenantIn, db: DB, su: User = Depends(require_superuser)):
    """Cria o tenant e o primeiro admin dele (papel admin, sem poderes de plataforma)."""
    if db.query(Tenant).filter_by(slug=body.slug).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Slug já existe")
    if db.query(User).filter_by(username=body.admin_username).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Usuário já existe")
    tenant = Tenant(slug=body.slug, name=body.name)
    db.add(tenant)
    db.flush()
    db.add(
        User(
            username=body.admin_username,
            password_hash=hash_password(body.admin_password),
            role=Role.ADMIN.value,
            tenant_id=tenant.id,
        )
    )
    audit(db, su, "tenant.create", body.slug)
    db.commit()
    return tenant
