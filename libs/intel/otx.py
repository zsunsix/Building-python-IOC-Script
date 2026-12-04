"""Conector AlienVault OTX: indicadores dos pulses assinados."""

from datetime import datetime

import httpx

from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, dedupe, normalize

BASE_URL = "https://otx.alienvault.com"
TYPE_MAP = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "FileHash-MD5": "hash",
    "FileHash-SHA1": "hash",
    "FileHash-SHA256": "hash",
}
MAX_PAGES = 50  # proteção contra paginação infinita


class OTXFeed:
    name = "otx"

    def __init__(self, api_key: str, client: httpx.Client, confidence: int = 60, base_url: str = BASE_URL):
        self.api_key = api_key
        self.client = client
        self.confidence = confidence
        self.base_url = base_url.rstrip("/")

    def fetch(self, since: datetime | None) -> list[IOCEntry]:
        url: str | None = f"{self.base_url}/api/v1/pulses/subscribed"
        params: dict | None = {"limit": 50}
        if since:
            params["modified_since"] = since.isoformat()
        headers = {"X-OTX-API-KEY": self.api_key}
        out = []
        for _ in range(MAX_PAGES):
            if not url:
                break
            try:
                r = self.client.get(url, params=params, headers=headers, timeout=60)
                r.raise_for_status()
                data = r.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise FeedError(f"OTX: {exc}") from exc
            for pulse in data.get("results", []):
                for ind in pulse.get("indicators", []):
                    if ind.get("is_active", 1) == 0:
                        continue
                    ioc_type = TYPE_MAP.get(ind.get("type", ""))
                    if ioc_type:
                        out.append(normalize(ioc_type, ind.get("indicator", ""), self.confidence, "otx"))
            url, params = data.get("next"), None  # "next" já traz os parâmetros
        return dedupe(out)
