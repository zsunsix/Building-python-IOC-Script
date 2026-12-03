import jwt as pyjwt
import pyotp
import pytest

from libs.common.config import Settings
from libs.security import mfa
from libs.security.jwt import create_token, decode_token
from libs.security.passwords import hash_password, verify_password
from libs.security.rbac import Role, has_role

S = Settings(jwt_secret="x" * 32)


def test_jwt_roundtrip_and_tamper():
    token = create_token("ana", "analyst", S)
    assert decode_token(token, S)["role"] == "analyst"
    with pytest.raises(pyjwt.PyJWTError):
        decode_token(token, Settings(jwt_secret="y" * 32))


def test_short_secret_is_rejected():
    with pytest.raises(ValueError):
        Settings(jwt_secret="curto")


def test_rbac_hierarchy():
    assert has_role("admin", Role.MANAGER)
    assert has_role(Role.ANALYST, Role.VIEWER)
    assert not has_role("viewer", Role.ANALYST)


def test_password_hash():
    h = hash_password("s3nha-forte-123")
    assert verify_password("s3nha-forte-123", h)
    assert not verify_password("errada", h)


def test_totp():
    secret = mfa.new_secret()
    assert mfa.verify_code(secret, pyotp.TOTP(secret).now())
    assert not mfa.verify_code(secret, "000000")
