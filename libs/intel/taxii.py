"""Conector TAXII 2.1: lê objetos `indicator` STIX 2.1 de uma coleção.

Os padrões STIX são lidos de forma conservadora: cada comparação de igualdade simples
(`[ipv4-addr:value = '1.2.3.4']`, `[file:hashes.'SHA-256' = '...']`, ligadas por OR ou AND)
vira um IOC. Padrões com outros operadores (MATCHES, LIKE, ISSUBSET, sequências
temporais) são ignorados.
"""

import re
from datetime import datetime

import httpx

from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, dedupe, normalize

ACCEPT = "application/taxii+json;version=2.1"
_COMPARISON = re.compile(r"([a-z0-9-]+):([\w.'\- ]+?)\s*=\s*'((?:[^'\\]|\\.)*)'", re.IGNORECASE)
_PATH_TO_TYPE = {
    ("ipv4-addr", "value"): "ip",
    ("ipv6-addr", "value"): "ip",
    ("domain-name", "value"): "domain",
}
MAX_PAGES = 100


def parse_pattern(pattern: str) -> list[tuple[str, str]]:
    """Extrai pares (tipo_ioc, valor) de um padrão STIX."""
    out = []
    for obj, path, value in _COMPARISON.findall(pattern or ""):
        obj, path = obj.lower(), path.strip().lower()
        if obj == "file" and path.startswith("hashes."):
            out.append(("hash", value))
        elif (obj, path) in _PATH_TO_TYPE:
            out.append((_PATH_TO_TYPE[(obj, path)], value))
    return out


class TAXIIFeed:
    name = "taxii"

    def __init__(
        self,
        collection_url: str,
        client: httpx.Client,
        username: str | None = None,
        password: str | None = None,
        confidence: int = 60,
    ):
        self.collection_url = collection_url.rstrip("/") + "/"
        self.client = client
        self.auth = (username, password) if username else None
        self.confidence = confidence

    def fetch(self, since: datetime | None) -> list[IOCEntry]:
        params: dict = {"match[type]": "indicator", "limit": 500}
        if since:
            params["added_after"] = since.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        out = []
        for _ in range(MAX_PAGES):
            try:
                r = self.client.get(
                    self.collection_url + "objects/",
                    params=params,
                    headers={"Accept": ACCEPT},
                    auth=self.auth,
                    timeout=60,
                )
                r.raise_for_status()
                envelope = r.json() if r.content else {}
            except (httpx.HTTPError, ValueError) as exc:
                raise FeedError(f"TAXII: {exc}") from exc
            for obj in envelope.get("objects", []):
                if obj.get("type") != "indicator" or obj.get("revoked"):
                    continue
                if obj.get("pattern_type", "stix") != "stix":
                    continue
                confidence = obj.get("confidence", self.confidence)
                for ioc_type, value in parse_pattern(obj.get("pattern", "")):
                    out.append(normalize(ioc_type, value, confidence, "taxii"))
            if not envelope.get("more") or not envelope.get("next"):
                break
            params["next"] = envelope["next"]
        return dedupe(out)
