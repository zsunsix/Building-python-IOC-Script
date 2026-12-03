import os
import tempfile

# Precisa vir antes de qualquer import do projeto: o engine lê a config ao ser importado.
_tmp = tempfile.mkdtemp(prefix="xdr-test-")
os.environ.update(
    DATABASE_URL=f"sqlite:///{_tmp}/test.db",
    EVENT_BUS="memory",
    JWT_SECRET="test-secret-not-for-production-0123456789",
    ADMIN_USERNAME="admin",
    ADMIN_PASSWORD="admin-test-password",
    OPENSEARCH_URL="",
)

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def login(client, username="admin", password="admin-test-password", otp=None) -> dict:
    r = client.post("/auth/login", json={"username": username, "password": password, "otp": otp})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin_headers(client):
    return login(client)
