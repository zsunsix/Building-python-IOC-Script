import json
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from libs.common.cache import MemoryCache
from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, dedupe, normalize
from libs.intel.misp import MISPFeed
from libs.intel.otx import OTXFeed
from libs.intel.sync import sync_feed, upsert_iocs
from libs.intel.taxii import TAXIIFeed, parse_pattern
from libs.intel.virustotal import VirusTotalClient
from libs.storage.db import Base
from libs.storage.models import IOC, FeedState

SINCE = datetime(2026, 11, 1, tzinfo=UTC)


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_normalize_validates_types():
    assert normalize("ip", " 198.51.100.1 ", 50, "x").value == "198.51.100.1"
    assert normalize("ip", "999.1.1.1", 50, "x") is None
    assert normalize("domain", "Evil.Example.COM.", 50, "x").value == "evil.example.com"
    assert normalize("domain", "not a domain", 50, "x") is None
    assert normalize("hash", "A" * 64, 50, "x").value == "a" * 64
    assert normalize("hash", "abc", 50, "x") is None
    assert normalize("ip", "1.1.1.1", 150, "x").confidence == 100


def test_dedupe_keeps_highest_confidence():
    out = dedupe([IOCEntry("a.com", "domain", 40), None, IOCEntry("a.com", "domain", 80)])
    assert out == [IOCEntry("a.com", "domain", 80)]


def test_misp_feed_parses_and_paginates():
    pages = {
        1: [
            {"type": "ip-dst", "value": "203.0.113.10"},
            {"type": "filename|sha256", "value": "evil.exe|" + "b" * 64},
            {"type": "domain|ip", "value": "bad.example|203.0.113.11"},
        ],
        2: [{"type": "url", "value": "http://ignorado"}],
    }
    seen = []

    def handler(req: httpx.Request):
        body = json.loads(req.content)
        seen.append(body)
        assert req.headers["Authorization"] == "k"
        return httpx.Response(200, json={"response": {"Attribute": pages.get(body["page"], [])}})

    feed = MISPFeed("https://misp.local/", "k", client(handler), confidence=75, page_size=3)
    got = {(e.type, e.value) for e in feed.fetch(SINCE)}
    assert got == {("ip", "203.0.113.10"), ("hash", "b" * 64), ("domain", "bad.example")}
    assert [b["page"] for b in seen] == [1, 2]
    assert seen[0]["timestamp"] == int(SINCE.timestamp()) and seen[0]["to_ids"] == 1


def test_misp_error_raises_feed_error():
    feed = MISPFeed("https://misp.local", "k", client(lambda r: httpx.Response(403)))
    with pytest.raises(FeedError):
        feed.fetch(None)


def test_otx_follows_next_and_skips_inactive():
    def handler(req: httpx.Request):
        assert req.headers["X-OTX-API-KEY"] == "otx"
        if "page=2" in str(req.url):
            return httpx.Response(200, json={"results": [{"indicators": [{"type": "IPv4", "indicator": "1.2.3.4"}]}]})
        return httpx.Response(
            200,
            json={
                "next": "https://otx.test/api/v1/pulses/subscribed?page=2",
                "results": [
                    {
                        "indicators": [
                            {"type": "domain", "indicator": "c2.example"},
                            {"type": "FileHash-MD5", "indicator": "c" * 32, "is_active": 0},
                            {"type": "URL", "indicator": "http://x"},
                        ]
                    }
                ],
            },
        )

    feed = OTXFeed("otx", client(handler), base_url="https://otx.test")
    assert {(e.type, e.value) for e in feed.fetch(SINCE)} == {("domain", "c2.example"), ("ip", "1.2.3.4")}


def test_stix_pattern_parser():
    p = "[ipv4-addr:value = '198.51.100.7'] OR [file:hashes.'SHA-256' = '" + "d" * 64 + "']"
    assert parse_pattern(p) == [("ip", "198.51.100.7"), ("hash", "d" * 64)]
    assert parse_pattern("[domain-name:value = 'x.example']") == [("domain", "x.example")]
    assert parse_pattern("[url:value MATCHES '^http']") == []


def test_taxii_feed_paginates_and_filters():
    calls = []

    def handler(req: httpx.Request):
        calls.append(dict(req.url.params))
        assert req.headers["Accept"].startswith("application/taxii+json")
        if req.url.params.get("next") == "p2":
            objs = [{"type": "indicator", "pattern": "[domain-name:value = 'two.example']"}]
            return httpx.Response(200, json={"more": False, "objects": objs})
        objs = [
            {"type": "indicator", "pattern": "[ipv4-addr:value = '192.0.2.1']", "confidence": 90},
            {"type": "indicator", "pattern": "[ipv4-addr:value = '192.0.2.2']", "revoked": True},
            {"type": "malware", "name": "x"},
        ]
        return httpx.Response(200, json={"more": True, "next": "p2", "objects": objs})

    feed = TAXIIFeed("https://taxii.test/api/collections/abc", client(handler), "u", "p")
    got = {(e.type, e.value, e.confidence) for e in feed.fetch(SINCE)}
    assert got == {("ip", "192.0.2.1", 90), ("domain", "two.example", 60)}
    assert calls[0]["added_after"].startswith("2026-11-01T00:00:00") and calls[1]["next"] == "p2"


def test_virustotal_lookup_cache_and_errors():
    hits = []

    def handler(req: httpx.Request):
        hits.append(req.url.path)
        assert req.headers["x-apikey"] == "vt"
        if req.url.path.endswith("/domains/nao.example"):
            return httpx.Response(404)
        if req.url.path.endswith("/ip_addresses/192.0.2.9"):
            return httpx.Response(429)
        stats = {"malicious": 40, "suspicious": 2, "harmless": 0, "undetected": 20}
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats, "reputation": -50}}})

    vt = VirusTotalClient("vt", client(handler), MemoryCache(), base_url="https://vt.test/api/v3")
    r = vt.lookup("hash", "E" * 64)
    assert (r.status, r.verdict, r.malicious) == ("found", "malicious", 40)
    assert r.suggested_confidence == 86
    vt.lookup("hash", "e" * 64)
    assert len(hits) == 1  # segunda consulta veio do cache
    assert vt.lookup("domain", "nao.example").status == "not_found"
    assert vt.lookup("ip", "192.0.2.9").status == "rate_limited"
    vt.lookup("ip", "192.0.2.9")
    assert hits.count("/api/v3/ip_addresses/192.0.2.9") == 2  # 429 não vai para o cache
    with pytest.raises(ValueError):
        vt.lookup("ip", "não é ip")


@pytest.fixture
def session_factory():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def test_upsert_creates_and_raises_confidence(session_factory):
    with session_factory() as db:
        db.add(IOC(value="a.example", type="domain", confidence=50, source="manual"))
        db.commit()
        created, updated = upsert_iocs(
            db,
            [IOCEntry("a.example", "domain", 80, "otx"), IOCEntry("a.example", "domain", 10, "x")]
            + [IOCEntry("b.example", "domain", 60, "otx")],
        )
        assert (created, updated) == (1, 1)
        rows = {r.value: r for r in db.scalars(select(IOC))}
        assert rows["a.example"].confidence == 80 and rows["a.example"].source == "manual"


class FakeFeed:
    name = "fake"

    def __init__(self, result):
        self.result = result
        self.since = []

    def fetch(self, since):
        self.since.append(since)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_sync_feed_tracks_state(session_factory):
    feed = FakeFeed([IOCEntry("192.0.2.50", "ip", 70, "fake")])
    state = sync_feed(feed, session_factory, first_sync_days=7)
    assert state.last_count == 1 and state.last_error is None
    first_since = feed.since[0]
    assert (datetime.now(UTC) - first_since).days == 7

    feed.result = FeedError("caiu")
    sync_feed(feed, session_factory)
    with session_factory() as db:
        st = db.get(FeedState, "fake")
        assert st.last_error == "caiu" and st.last_count == 1
        assert db.scalars(select(IOC)).one().value == "192.0.2.50"


def test_sslbl_ja3_feed():
    from libs.intel.sslbl import SSLBLJA3Feed

    csv_text = (
        "# abuse.ch SSLBL JA3\n# ja3_md5,Firstseen,Lastseen,Listingreason\n"
        "e7d705a3286e19ea42f587b344ee6865,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
        "nao-e-md5,2017-07-14,2019-07-27,Lixo\n"
    )
    feed = SSLBLJA3Feed(client(lambda r: httpx.Response(200, text=csv_text)))
    [e] = feed.fetch(None)
    assert (e.type, e.value, e.source) == ("ja3", "e7d705a3286e19ea42f587b344ee6865", "sslbl:Dridex")


def test_memory_cache_incr():
    c = MemoryCache()
    assert [c.incr("k", 60) for _ in range(3)] == [1, 2, 3]
