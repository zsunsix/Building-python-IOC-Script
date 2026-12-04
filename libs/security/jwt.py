"""Tokens JWT (PyJWT). O segredo vem sempre da configuração, nunca do código."""

from datetime import UTC, datetime, timedelta

import jwt

from libs.common.config import Settings


def create_token(subject: str, role: str, settings: Settings, tenant_id: int | None = None) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "role": role,
        "tid": tenant_id,  # informativo: o tenant efetivo sempre vem do banco
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_expire_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str, settings: Settings) -> dict:
    """Levanta jwt.PyJWTError se o token for inválido ou expirado."""
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "role", "exp"]},
    )
