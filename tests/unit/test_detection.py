from pathlib import Path

import pytest

from libs.detection.correlation import calculate_risk, severity_for
from libs.detection.ioc import IOCEntry, IOCIndex
from libs.detection.pipeline import analyze
from libs.detection.sigma_engine import SigmaEngine
from libs.detection.yara_engine import YaraEngine, yara
from libs.schemas.events import Match, RawEvent

ROOT = Path(__file__).resolve().parents[2]


def test_ioc_match_is_case_insensitive():
    idx = IOCIndex([IOCEntry("Evil.COM", "domain", 80, "otx")])
    ev = RawEvent(agent_id="a1", event_type="dns", domain="evil.com")
    [m] = idx.match_event(ev)
    assert m.engine == "ioc" and m.score == 80


def test_ioc_type_must_match_field():
    idx = IOCIndex([IOCEntry("10.0.0.1", "ip")])
    assert idx.match_event(RawEvent(agent_id="a", event_type="x", domain="10.0.0.1")) == []


def test_risk_is_capped_at_100():
    matches = [Match(engine="ioc", rule="r", score=70)] * 3
    assert calculate_risk(matches) == 100
    assert severity_for(100) == "critical"
    assert severity_for(0) == "info"


def test_sigma_stub_matches_encoded_powershell():
    sigma = SigmaEngine(str(ROOT / "rules/sigma"))
    ev = RawEvent(agent_id="a", event_type="process", process="powershell.exe", command_line="powershell -enc ZQBj")
    [m] = sigma.evaluate(ev)
    assert m.engine == "sigma" and m.score == 70
    benign = RawEvent(agent_id="a", event_type="process", process="powershell.exe", command_line="Get-Date")
    assert sigma.evaluate(benign) == []


def test_pipeline_combines_engines():
    idx = IOCIndex([IOCEntry("powershell.exe", "process", 20)])
    sigma = SigmaEngine(str(ROOT / "rules/sigma"))
    ev = RawEvent(agent_id="a", event_type="process", process="powershell.exe", command_line="-EncodedCommand x")
    det = analyze(ev, idx, sigma)
    assert det.risk_score == 90 and det.severity == "critical"
    assert analyze(RawEvent(agent_id="a", event_type="process", process="calc.exe"), idx, sigma) is None


@pytest.mark.skipif(yara is None, reason="yara-python não instalado")
def test_yara_detects_eicar():
    engine = YaraEngine(str(ROOT / "rules/yara"))
    [m] = engine.scan_bytes(b"xx EICAR-STANDARD-ANTIVIRUS-TEST-FILE xx")
    assert m.rule == "EICAR_Test_File"
