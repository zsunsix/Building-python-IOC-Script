import hashlib
import struct

import pytest

from libs.common.cache import MemoryCache
from libs.common.config import Settings
from libs.detection.dga import detect_dga, dga_score
from libs.detection.ioc import IOCEntry, IOCIndex
from libs.detection.ja3 import ClientHelloError, ja3_hash, ja3_string
from libs.detection.pipeline import analyze, build_detectors, ids_from_event
from libs.detection.sigma_engine import SigmaEngine
from libs.ml.baseline import HostBaseline
from libs.schemas.events import RawEvent

LEGIT = ["google.com", "mercadolivre.com.br", "stackoverflow.com", "wikipedia.org", "magazineluiza.com.br",
         "githubusercontent.com", "atlassian.net", "kubernetes.io", "accounts.google.com", "netflix.com"]  # fmt: skip
DGA = ["xjwqpzkrtv.com", "a8f3k2l9qz.net", "kq3j9x2mfn7z.info", "qwhzxvbnmlk.biz", "zt9g7hx2k4p1q.org",
       "vgyzqoxkpw.ru", "3k1d9f8a7c2b.com", "bxncgqwueyrt.top"]  # fmt: skip


@pytest.mark.parametrize("domain", LEGIT)
def test_dga_legit_domains_score_low(domain):
    assert dga_score(domain) < 0.5


@pytest.mark.parametrize("domain", DGA)
def test_dga_random_domains_score_high(domain):
    assert dga_score(domain) > 0.8


def test_dga_detector_and_allowlist():
    ev = RawEvent(agent_id="a", event_type="dns", domain="xjwqpzkrtv.com")
    [m] = detect_dga(ev)
    assert m.engine == "dga" and m.score >= 60
    assert detect_dga(ev, allowlist=("xjwqpzkrtv.com",)) == []
    assert detect_dga(RawEvent(agent_id="a", event_type="dns", domain="cdn.amazonaws.com")) == []


def client_hello(version=0x0303, ciphers=(0x0A0A, 0x1301, 0xC02F), exts=None) -> bytes:
    exts = exts or [
        (0x1A1A, b""),  # GREASE
        (0, b"\x00\x0b\x00\x00\x08example."),
        (10, struct.pack("!H", 6) + struct.pack("!HHH", 0x2A2A, 29, 23)),
        (11, b"\x01\x00"),
    ]
    ext_bytes = b"".join(struct.pack("!HH", t, len(b)) + b for t, b in exts)
    body = (
        struct.pack("!H", version)
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!H", 2 * len(ciphers))
        + b"".join(struct.pack("!H", c) for c in ciphers)
        + b"\x01\x00"
        + struct.pack("!H", len(ext_bytes))
        + ext_bytes
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def test_ja3_string_skips_grease():
    rec = client_hello()
    assert ja3_string(rec) == "771,4865-49199,0-10-11,29-23,0"
    assert ja3_hash(rec) == hashlib.md5(b"771,4865-49199,0-10-11,29-23,0").hexdigest()


def test_ja3_rejects_garbage():
    with pytest.raises(ClientHelloError):
        ja3_string(b"\x17\x03\x03\x00\x01\x00")
    with pytest.raises(ClientHelloError):
        ja3_string(client_hello()[:20])


def test_ja3_ioc_match():
    idx = IOCIndex([IOCEntry("e7d705a3286e19ea42f587b344ee6865", "ja3", 75, "sslbl:Dridex")])
    ev = RawEvent(agent_id="s", event_type="tls", ja3="E7D705A3286E19EA42F587B344EE6865")
    [m] = idx.match_event(ev)
    assert m.rule == "ja3:e7d705a3286e19ea42f587b344ee6865"


def test_ids_alert_to_match():
    ev = RawEvent(agent_id="s", event_type="ids_alert", data={"ids_alert": {"signature": "ET X", "severity": 2}})
    [m] = ids_from_event(ev)
    assert (m.engine, m.score) == ("ids", 50)


def proc(parent, child, cmd="x", host="h1"):
    return RawEvent(agent_id=host, host=host, event_type="process", process=child, command_line=cmd,
                    data={"parent_exe": parent})  # fmt: skip


def test_ml_rare_pair_only_after_warmup():
    ml = HostBaseline(MemoryCache(), min_host_events=5, min_samples=1000)
    for _ in range(6):
        assert ml.observe(proc(r"C:\explorer.exe", "chrome.exe")) == []
    [m] = ml.observe(proc(r"C:\Office\WINWORD.EXE", "powershell.exe"))
    assert m.engine == "ml" and "winword.exe -> powershell.exe" in m.rule
    assert ml.observe(proc(r"C:\Office\WINWORD.EXE", "powershell.exe")) == []  # já visto
    other = HostBaseline(ml.cache, min_host_events=5, min_samples=1000)
    assert other.observe(proc("winword.exe", "powershell.exe", host="h2")) == []  # outro host ainda aquecendo


def test_ml_cmdline_outlier():
    ml = HostBaseline(MemoryCache(), min_host_events=10**6, min_samples=50)
    for i in range(80):
        assert ml.observe(proc("services.exe", "svchost.exe", f"svchost.exe -k netsvcs -p -s Svc{i % 7}")) == []
    payload = (
        "svchost.exe -enc " + "SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4A" * 3
    )
    [m] = ml.observe(proc("services.exe", "svchost.exe", payload))
    assert m.rule == "linha de comando atípica para svchost.exe"


def test_build_detectors_respects_settings(tmp_path):
    s = Settings(jwt_secret="x" * 32, ml_enabled=False, dga_allowlist="xjwqpzkrtv.com")
    dets = build_detectors(s, MemoryCache())
    ev = RawEvent(agent_id="a", event_type="dns", domain="xjwqpzkrtv.com")
    assert analyze(ev, IOCIndex(), SigmaEngine(str(tmp_path)), dets) is None
    s2 = Settings(jwt_secret="x" * 32)
    det = analyze(ev, IOCIndex(), SigmaEngine(str(tmp_path)), build_detectors(s2, MemoryCache()))
    assert [m.engine for m in det.matches] == ["dga"]
