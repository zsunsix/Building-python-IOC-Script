import json

import httpx
import pytest

from agent.common import response
from libs.hunt.store import EventIndexer, EventStore
from libs.storage.migrate import upgrade_db


def test_event_store_bulk_uses_tenant_index():
    seen = []

    def handler(req):
        seen.append(req.content.decode())
        return httpx.Response(200, json={"errors": False, "items": []})

    store = EventStore("http://os.test", httpx.Client(transport=httpx.MockTransport(handler)))
    idx = EventIndexer(store, batch_size=2)
    idx.add({"event_id": "a", "tenant_id": 3})
    assert seen == []
    idx.add({"event_id": "b", "tenant_id": 7})
    lines = [json.loads(line) for line in seen[0].strip().split("\n")]
    assert lines[0] == {"index": {"_index": "xdr-events-3", "_id": "a"}}
    assert lines[2]["index"]["_index"] == "xdr-events-7"


def test_execute_refuses_when_not_allowed():
    ok, out = response.execute({"action": "kill_process", "params": {"pid": 999}}, "http://api", allowed=False)
    assert not ok and "--allow-response" in out


def test_kill_process_protections(monkeypatch):
    with pytest.raises(response.ActionError):
        response.kill_process({"pid": 4})

    class FakeProc:
        killed = False

        def __init__(self, pid):
            pass

        def name(self):
            return FakeProc.name_value

        def exe(self):
            return "/usr/bin/evil"

        def kill(self):
            FakeProc.killed = True

        def wait(self, timeout):
            pass

    monkeypatch.setattr(response.psutil, "Process", FakeProc)
    FakeProc.name_value = "lsass.exe"
    with pytest.raises(response.ActionError, match="protegido"):
        response.kill_process({"pid": 1234})
    FakeProc.name_value = "evil"
    with pytest.raises(response.ActionError, match="nada foi feito"):
        response.kill_process({"pid": 1234, "exe": "/usr/bin/outro"})
    assert not FakeProc.killed
    assert "encerrado" in response.kill_process({"pid": 1234, "exe": "/usr/bin/evil"})
    assert FakeProc.killed


def test_isolation_commands_keep_api_reachable(monkeypatch):
    cmds = []
    monkeypatch.setattr(response, "_run", lambda cmd: cmds.append(cmd) or "")
    response.isolate_host("https://203.0.113.10:8000", system="Linux")
    assert ["iptables", "-A", "XDR_ISOLATE", "-d", "203.0.113.10", "-j", "ACCEPT"] in cmds
    assert cmds[-1] == ["iptables", "-I", "OUTPUT", "1", "-j", "XDR_ISOLATE"]
    cmds.clear()
    response.isolate_host("https://203.0.113.10", system="Windows")
    assert any("remoteip=203.0.113.10" in c for c in cmds[-1])
    with pytest.raises(response.ActionError):
        response.isolate_host("https://203.0.113.10", system="Darwin")


def test_migration_upgrades_phase3_database(tmp_path):
    from alembic import command
    from sqlalchemy import create_engine, text

    from libs.storage.migrate import _config

    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    command.upgrade(_config(engine), "0001")
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE alembic_version"))  # banco criado por create_all nas fases 1-3
        conn.execute(
            text(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES ('adm','x','admin','2026-01-01')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO iocs (value, type, confidence, source, created_at) VALUES "
                "('1.1.1.1', 'ip', 50, 'otx', '2026-01-01'), ('2.2.2.2', 'ip', 50, NULL, '2026-01-01')"
            )
        )
    upgrade_db(engine)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0002"
        assert conn.execute(text("SELECT tenant_id, is_superuser FROM users")).one() == (1, 1)
        rows = dict(conn.execute(text("SELECT value, tenant_id FROM iocs")).all())
        assert rows == {"1.1.1.1": None, "2.2.2.2": 1}
