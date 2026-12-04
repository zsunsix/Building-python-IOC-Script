from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError

from app.core.deps import DB, audit, current_user, require
from app.schemas import LoginIn, MFAEnrollOut, MFAVerifyIn, TokenOut, UserIn
from libs.common.config import get_settings
from libs.security import mfa
from libs.security.jwt import create_token
from libs.security.passwords import hash_password, verify_password
from libs.security.rbac import Role
from libs.storage.models import MFASecret, Tenant, User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, db: DB):
    user = db.query(User).filter_by(username=body.username).first()
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Credenciais inválidas")

    secret = db.query(MFASecret).filter_by(user_id=user.id, confirmed=True).first()
    if secret is not None:
        if not body.otp:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Código MFA obrigatório")
        if not mfa.verify_code(secret.secret, body.otp):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Código MFA inválido")

    audit(db, user, "auth.login")
    db.commit()
    return TokenOut(access_token=create_token(user.username, user.role, get_settings(), tenant_id=user.tenant_id))


@router.post("/mfa", response_model=MFAEnrollOut)
def mfa_enroll(db: DB, user: User = Depends(current_user)):
    """Gera um segredo TOTP. Só passa a valer depois de confirmado em /auth/mfa/verify."""
    existing = db.query(MFASecret).filter_by(user_id=user.id).first()
    if existing and existing.confirmed:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA já ativado")
    secret = mfa.new_secret()
    if existing:
        existing.secret = secret
    else:
        db.add(MFASecret(user_id=user.id, secret=secret))
    audit(db, user, "auth.mfa.enroll")
    db.commit()
    return MFAEnrollOut(secret=secret, provisioning_uri=mfa.provisioning_uri(secret, user.username))


@router.post("/mfa/verify", status_code=204)
def mfa_verify(body: MFAVerifyIn, db: DB, user: User = Depends(current_user)):
    record = db.query(MFASecret).filter_by(user_id=user.id).first()
    if record is None or not mfa.verify_code(record.secret, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Código inválido")
    record.confirmed = True
    audit(db, user, "auth.mfa.confirm")
    db.commit()


@router.post("/users", status_code=201)
def create_user(body: UserIn, db: DB, admin: User = Depends(require(Role.ADMIN))):
    """Admin cria usuários no próprio tenant; superusuário pode escolher o tenant."""
    tenant_id = admin.tenant_id
    if body.tenant_id is not None and body.tenant_id != admin.tenant_id:
        if not admin.is_superuser:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Só superusuário cria usuários em outro tenant")
        if db.get(Tenant, body.tenant_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Tenant não encontrado")
        tenant_id = body.tenant_id
    db.add(
        User(
            username=body.username,
            password_hash=hash_password(body.password),
            role=body.role.value,
            tenant_id=tenant_id,
        )
    )
    audit(db, admin, "user.create", body.username)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Usuário já existe") from None
    return {"username": body.username, "role": body.role.value, "tenant_id": tenant_id}
