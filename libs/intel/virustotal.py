"""VirusTotal v3: enriquecimento sob demanda de hash, IP e domínio, com cache.

A API gratuita permite 4 consultas por minuto e 500 por dia. Por isso o resultado fica
em cache (Redis em produção) e um 429 é devolvido como `rate_limited`, sem exceção.
"""

import json
from dataclasses import asdict, dataclass

import httpx

from libs.common.cache import Cache
from libs.intel.base import normalize

BASE_URL = "https://www.virustotal.com/api/v3"
ENDPOINT = {"hash": "files", "ip": "ip_addresses", "domain": "domains"}
CACHE_TTL = 24 * 3600


@dataclass
class Enrichment:
    type: str
    value: str
    status: str  # found | not_found | rate_limited | error
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    verdict: str = "unknown"  # malicious | suspicious | clean | unknown
    link: str | None = None

    @property
    def suggested_confidence(self) -> int:
        """Confiança sugerida para cadastrar o indicador como IOC."""
        total = self.malicious + self.suspicious + self.harmless + self.undetected
        if not total:
            return 0
        return min(100, round(100 * (self.malicious + 0.5 * self.suspicious) / total) + 20)


def _verdict(malicious: int, suspicious: int) -> str:
    if malicious >= 3:
        return "malicious"
    if malicious or suspicious >= 3:
        return "suspicious"
    return "clean"


class VirusTotalClient:
    def __init__(self, api_key: str, client: httpx.Client, cache: Cache, base_url: str = BASE_URL):
        self.api_key = api_key
        self.client = client
        self.cache = cache
        self.base_url = base_url.rstrip("/")

    def lookup(self, ioc_type: str, value: str) -> Enrichment:
        entry = normalize(ioc_type, value, 0, "virustotal")
        if entry is None:
            raise ValueError(f"valor inválido para o tipo {ioc_type}")
        key = f"vt:{entry.type}:{entry.value}"
        if (cached := self.cache.get(key)) is not None:
            return Enrichment(**json.loads(cached))

        result = self._query(entry.type, entry.value)
        if result.status in ("found", "not_found"):
            self.cache.set(key, json.dumps(asdict(result)), CACHE_TTL)
        return result

    def _query(self, ioc_type: str, value: str) -> Enrichment:
        url = f"{self.base_url}/{ENDPOINT[ioc_type]}/{value}"
        try:
            r = self.client.get(url, headers={"x-apikey": self.api_key}, timeout=30)
        except httpx.HTTPError:
            return Enrichment(ioc_type, value, "error")
        if r.status_code == 404:
            return Enrichment(ioc_type, value, "not_found")
        if r.status_code == 429:
            return Enrichment(ioc_type, value, "rate_limited")
        if r.status_code != 200:
            return Enrichment(ioc_type, value, "error")
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        gui = {"hash": "file", "ip": "ip-address", "domain": "domain"}[ioc_type]
        return Enrichment(
            type=ioc_type,
            value=value,
            status="found",
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            reputation=attrs.get("reputation"),
            verdict=_verdict(stats.get("malicious", 0), stats.get("suspicious", 0)),
            link=f"https://www.virustotal.com/gui/{gui}/{value}",
        )
