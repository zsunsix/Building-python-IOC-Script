import pyotp

from libs.detection.ioc import IOCEntry, IOCIndex
from libs.detection.sigma_engine import SigmaEngine
from libs.events.bus import TOPIC_ALERTS, TOPIC_RAW_EVENTS
from services.worker import worker
from tests.conftest import login


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "database": True}


def test_endpoints_require_auth(client):
    for path in ("/iocs", "/alerts", "/agents", "/detections", "/audit"):
        assert client.get(path).status_code == 401


def test_bad_login(client):
    assert client.post("/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401


def test_ioc_crud_and_duplicate(client, admin_headers):
    body = {"value": "203.0.113.7", "type": "ip", "confidence": 90, "source": "teste"}
    assert client.post("/iocs", json=body, headers=admin_headers).status_code == 201
    assert client.post("/iocs", json=body, headers=admin_headers).status_code == 409
    values = [i["value"] for i in client.get("/iocs", headers=admin_headers).json()]
    assert "203.0.113.7" in values


def test_rbac_viewer_cannot_write(client, admin_headers):
    r = client.post(
        "/auth/users",
        json={"username": "vera", "password": "viewer-password-1", "role": "viewer"},
        headers=admin_headers,
    )
    assert r.status_code == 201
    viewer = login(client, "vera", "viewer-password-1")
    assert client.get("/iocs", headers=viewer).status_code == 200
    assert client.post("/iocs", json={"value": "x.com", "type": "domain"}, headers=viewer).status_code == 403
    assert client.get("/audit", headers=viewer).status_code == 403


def test_mfa_flow(client, admin_headers):
    client.post(
        "/auth/users",
        json={"username": "mara", "password": "mfa-user-password", "role": "analyst"},
        headers=admin_headers,
    )
    h = login(client, "mara", "mfa-user-password")
    secret = client.post("/auth/mfa", headers=h).json()["secret"]
    assert client.post("/auth/mfa/verify", json={"code": pyotp.TOTP(secret).now()}, headers=h).status_code == 204
    r = client.post("/auth/login", json={"username": "mara", "password": "mfa-user-password"})
    assert r.status_code == 401
    login(client, "mara", "mfa-user-password", otp=pyotp.TOTP(secret).now())


def test_events_flow_through_worker_to_alert(client, admin_headers):
    """Agente -> POST /events -> raw-events -> worker -> alerta no banco -> GET /alerts."""
    event = {"agent_id": "ag-1", "host": "endpoint01", "event_type": "network", "remote_ip": "198.51.100.9"}
    assert client.post("/events", json=[event], headers=admin_headers).status_code == 202

    bus = client.app.state.bus
    iocs = IOCIndex([IOCEntry("198.51.100.9", "ip", 85, "teste")])
    settings = worker.get_settings()
    for msg in bus.consume(TOPIC_RAW_EVENTS, "test"):
        worker.handle(msg, iocs, SigmaEngine("rules/sigma"), bus, settings)

    [published] = list(bus.consume(TOPIC_ALERTS, "test"))
    assert published["severity"] == "critical"
    alerts = client.get("/alerts", headers=admin_headers).json()
    assert any(a["agent_id"] == "ag-1" and a["risk_score"] == 85 for a in alerts)
    detections = client.get("/detections", headers=admin_headers).json()
    assert any(d["rule"] == "ip:198.51.100.9" for d in detections)


def test_audit_log_records_actions(client, admin_headers):
    actions = {a["action"] for a in client.get("/audit", headers=admin_headers).json()}
    assert {"auth.login", "ioc.create"} <= actions
