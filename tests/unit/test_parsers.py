from pathlib import Path

from libs.detection.sigma_engine import SigmaEngine
from libs.parsers.silketw import parse_silketw
from libs.parsers.suricata import parse_suricata
from libs.parsers.sysmon import parse_hashes, parse_sysmon
from libs.schemas.events import RawEvent

ROOT = Path(__file__).resolve().parents[2]
XML = (ROOT / "tests/fixtures/sysmon_process.xml").read_text()


def test_sysmon_xml_process_create():
    ev = parse_sysmon(XML, "ag-w")
    assert ev["event_type"] == "process" and ev["host"] == "WS01.corp.local"
    assert ev["process"] == "powershell.exe"
    assert ev["file_hash"] == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert ev["data"]["parent_exe"].endswith("WINWORD.EXE") and ev["data"]["os"] == "windows"
    # Os campos originais do Sysmon permitem que regras Sigma casem sem tradução.
    hits = SigmaEngine(str(ROOT / "rules/sigma")).evaluate(RawEvent.model_validate(ev))
    assert "PowerShell com comando codificado" in [m.rule for m in hits]


def test_sysmon_winlogbeat_network_and_dns():
    net = parse_sysmon(
        {
            "winlog": {
                "event_id": 3,
                "computer_name": "WS02",
                "event_data": {"Image": r"C:\x\rundll32.exe", "DestinationIp": "203.0.113.4", "DestinationPort": "443"},
            }
        },
        "ag",
    )
    assert (net["event_type"], net["remote_ip"], net["data"]["remote_port"]) == ("network", "203.0.113.4", 443)
    dns = parse_sysmon({"EventID": 22, "QueryName": "C2.Example.COM", "Image": "x.exe"}, "ag", host="h")
    assert (dns["event_type"], dns["domain"], dns["host"]) == ("dns", "c2.example.com", "h")


def test_sysmon_garbage_returns_none():
    assert parse_sysmon("<nao-xml", "a") is None
    assert parse_sysmon({"sem": "id"}, "a") is None
    assert parse_hashes("SHA256=AB,IMPHASH=CD") == {"sha256": "ab", "imphash": "cd"}


def test_silketw_process_dns_and_yara():
    proc = parse_silketw(
        {
            "ProviderName": "Microsoft-Windows-Kernel-Process",
            "EventName": "ProcessStart/Start",
            "ProcessID": 4,
            "XmlEventData": {"ImageName": r"\Device\HarddiskVolume3\Windows\System32\certutil.exe"},
            "YaraMatch": ["Suspicious_Rule"],
        },
        "ag",
        "ws",
    )
    assert proc["event_type"] == "process" and proc["process"] == "certutil.exe"
    assert proc["data"]["yara_matches"] == [{"rule": "Suspicious_Rule", "score": 70}]
    dns = parse_silketw({"ProviderName": "Microsoft-Windows-DNS-Client", "XmlEventData": {"QueryName": "A.B.COM"}}, "a")
    assert dns["domain"] == "a.b.com"
    ps = parse_silketw(
        {
            "ProviderName": "Microsoft-Windows-PowerShell",
            "XmlEventData": {"ScriptBlockText": "IEX (New-Object Net.WebClient)"},
        },
        "a",
    )
    assert ps["event_type"] == "powershell_script" and ps["data"]["ScriptBlockText"].startswith("IEX")
    assert parse_silketw({"x": 1}, "a") is None


def test_suricata_tls_dns_alert():
    tls = parse_suricata(
        {
            "event_type": "tls",
            "src_ip": "10.0.0.5",
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
            "tls": {"sni": "Evil.Example", "ja3": {"hash": "e7d705a3286e19ea42f587b344ee6865", "string": "771,..."}},
        },
        "sensor-1",
    )
    assert (tls["ja3"], tls["domain"], tls["remote_ip"]) == (
        "e7d705a3286e19ea42f587b344ee6865",
        "evil.example",
        "198.51.100.20",
    )
    dns = parse_suricata({"event_type": "dns", "dns": {"type": "query", "rrname": "x.example."}}, "s")
    assert dns["domain"] == "x.example"
    assert parse_suricata({"event_type": "dns", "dns": {"type": "answer", "rrname": "x"}}, "s") is None
    alert = parse_suricata({"event_type": "alert", "alert": {"signature": "ET MALWARE Test", "severity": 1}}, "s")
    assert alert["data"]["ids_alert"]["signature"] == "ET MALWARE Test"
    assert parse_suricata({"event_type": "flow"}, "s") is None
