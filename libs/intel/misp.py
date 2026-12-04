"""Conector MISP: busca atributos com to_ids=1 via /attributes/restSearch."""

from datetime import datetime

import httpx

from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, dedupe, normalize

TYPE_MAP = {
    "ip-dst": "ip",
    "ip-src": "ip",
    "ip-dst|port": "ip",
    "ip-src|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "domain|ip": "domain",
    "md5": "hash",
    "sha1": "hash",
    "sha256": "hash",
    "filename|md5": "hash",
    "filename|sha1": "hash",
    "filename|sha256": "hash",
}


def _value_for(misp_type: str, value: str) -> str:
    """Tipos compostos do MISP ("a|b"): escolhe a parte que interessa."""
    if "|" not in misp_type:
        return value
    left, _, right = value.partition("|")
    return right if misp_type.startswith("filename|") else left


class MISPFeed:
    name = "misp"

    def __init__(self, url: str, api_key: str, client: httpx.Client, confidence: int = 70, page_size: int = 1000):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.client = client
        self.confidence = confidence
        self.page_size = page_size

    def fetch(self, since: datetime | None) -> list[IOCEntry]:
        body = {
            "returnFormat": "json",
            "to_ids": 1,
            "deleted": False,
            "type": list(TYPE_MAP),
            "limit": self.page_size,
            "page": 1,
        }
        if since:
            body["timestamp"] = int(since.timestamp())
        headers = {"Authorization": self.api_key, "Accept": "application/json"}
        out = []
        while True:
            try:
                r = self.client.post(f"{self.url}/attributes/restSearch", json=body, headers=headers, timeout=60)
                r.raise_for_status()
                attrs = r.json().get("response", {}).get("Attribute", [])
            except (httpx.HTTPError, ValueError) as exc:
                raise FeedError(f"MISP: {exc}") from exc
            for a in attrs:
                ioc_type = TYPE_MAP.get(a.get("type", ""))
                if ioc_type:
                    out.append(normalize(ioc_type, _value_for(a["type"], a.get("value", "")), self.confidence, "misp"))
            if len(attrs) < self.page_size:
                break
            body["page"] += 1
        return dedupe(out)
