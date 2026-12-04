import hashlib

import httpx
import pytest

from libs.common.config import get_settings
from libs.detection.yara_engine import yara
from tests.conftest import login

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def vt_enabled(client, monkeypatch):
    """Liga o VirusTotal com respostas falsas e devolve a lista de URLs consultadas."""
    calls = []

    def handler(req: httpx.Request):
        calls.append(str(req.url))
        stats = {"malicious": 10, "suspicious": 0, "harmless": 0, "undetected": 50}
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}})

    monkeypatch.setattr(get_settings(), "virustotal_api_key", "test-key")
    original = client.app.state.http
    client.app.state.http = httpx.Client(transport=httpx.MockTransport(handler))
    yield calls
    client.app.state.http = original


def test_feeds_empty_without_config(client, admin_headers):
    assert client.get("/intel/feeds", headers=admin_headers).json() == []
    assert client.post("/intel/sync", headers=admin_headers).status_code == 409


def test_enrich_requires_key(client, admin_headers):
    assert client.get("/enrich/ip/192.0.2.1", headers=admin_headers).status_code == 503


def test_enrich_with_virustotal(client, admin_headers, vt_enabled):
    r = client.get("/enrich/domain/Bad.Example", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["value"] == "bad.example" and body["verdict"] == "malicious" and body["known_ioc"] is False
    assert vt_enabled == ["https://www.virustotal.com/api/v3/domains/bad.example"]
    assert client.get("/enrich/ip/nao-e-ip", headers=admin_headers).status_code == 422


@pytest.mark.skipif(yara is None, reason="yara-python não instalado")
def test_scan_detects_eicar_and_known_hash(client, admin_headers):
    sha = hashlib.sha256(EICAR).hexdigest()
    client.post("/iocs", json={"value": sha, "type": "hash", "confidence": 60}, headers=admin_headers)
    r = client.post("/scan", files={"file": ("eicar.com", EICAR)}, headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sha256"] == sha
    assert {m["engine"] for m in body["matches"]} == {"yara", "ioc"}
    assert body["risk_score"] == 90 and body["alert_id"]


def test_scan_clean_file_creates_no_alert(client, admin_headers):
    r = client.post("/scan", files={"file": ("ok.txt", b"arquivo limpo")}, headers=admin_headers)
    assert r.json()["matches"] == [] and r.json()["alert_id"] is None


def test_scan_uses_virustotal(client, admin_headers, vt_enabled):
    r = client.post("/scan", files={"file": ("x.bin", b"conteudo qualquer 123")}, headers=admin_headers)
    assert [m["engine"] for m in r.json()["matches"]] == ["virustotal"]
    assert r.json()["virustotal"]["verdict"] == "malicious"


def test_viewer_cannot_scan_or_sync(client, admin_headers):
    client.post(
        "/auth/users",
        json={"username": "vic", "password": "viewer-password-2", "role": "viewer"},
        headers=admin_headers,
    )

    h = login(client, "vic", "viewer-password-2")
    assert client.post("/scan", files={"file": ("a", b"a")}, headers=h).status_code == 403
    assert client.post("/intel/sync", headers=h).status_code == 403
    assert client.get("/intel/feeds", headers=h).status_code == 200
