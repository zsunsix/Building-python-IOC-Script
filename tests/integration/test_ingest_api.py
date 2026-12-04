from pathlib import Path

from libs.detection.ioc import IOCEntry, IOCIndex
from libs.detection.pipeline import ids_from_event, yara_from_event
from libs.detection.sigma_engine import SigmaEngine
from libs.events.bus import TOPIC_RAW_EVENTS
from services.worker import worker

XML = (Path(__file__).resolve().parents[1] / "fixtures/sysmon_process.xml").read_text()


def drain(client):
    return list(client.app.state.bus.consume(TOPIC_RAW_EVENTS, "t"))


def test_ingest_sysmon_xml(client, admin_headers):
    drain(client)
    r = client.post("/ingest/sysmon?agent_id=ws01", json=[XML, "<lixo", {"sem": "id"}], headers=admin_headers)
    assert r.json() == {"accepted": 1, "skipped": 2}
    [msg] = drain(client)
    det = worker.handle(msg, IOCIndex(), SigmaEngine("rules/sigma"), client.app.state.bus, worker.get_settings())
    assert det.event.host == "WS01.corp.local"
    assert "PowerShell com comando codificado" in [m.rule for m in det.matches]


def test_ingest_suricata_ja3_and_alert(client, admin_headers):
    drain(client)
    records = [
        {"event_type": "tls", "dest_ip": "198.51.100.30", "tls": {"ja3": {"hash": "e7d705a3286e19ea42f587b344ee6865"}}},
        {"event_type": "alert", "dest_ip": "198.51.100.31", "alert": {"signature": "ET TROJAN X", "severity": 1}},
        {"event_type": "flow"},
    ]
    r = client.post("/ingest/suricata?agent_id=sensor1&host=gw", json=records, headers=admin_headers)
    assert r.json() == {"accepted": 2, "skipped": 1}
    iocs = IOCIndex([IOCEntry("e7d705a3286e19ea42f587b344ee6865", "ja3", 75, "sslbl")])
    dets = [
        worker.handle(
            m,
            iocs,
            SigmaEngine("rules/sigma"),
            client.app.state.bus,
            worker.get_settings(),
            [yara_from_event, ids_from_event],
        )  # fmt: skip
        for m in drain(client)
    ]
    assert [d.matches[0].engine for d in dets] == ["ioc", "ids"]
    assert dets[1].severity == "critical"


def test_ingest_rejects_unknown_source_and_viewer(client, admin_headers):
    assert client.post("/ingest/zeek?agent_id=a", json=[], headers=admin_headers).status_code == 422
    assert client.post("/ingest/sysmon", json=[], headers=admin_headers).status_code == 422  # sem agent_id
