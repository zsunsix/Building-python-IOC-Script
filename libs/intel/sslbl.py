"""Feed abuse.ch SSLBL: fingerprints JA3 de malware e botnets (gratuito, sem chave)."""

import csv
import io
from datetime import datetime

import httpx

from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, dedupe, normalize

URL = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"


class SSLBLJA3Feed:
    name = "sslbl-ja3"

    def __init__(self, client: httpx.Client, confidence: int = 75, url: str = URL):
        self.client = client
        self.confidence = confidence
        self.url = url

    def fetch(self, since: datetime | None) -> list[IOCEntry]:
        # A lista é pequena e não tem filtro incremental: baixa inteira e o upsert deduplica.
        try:
            r = self.client.get(self.url, timeout=60)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise FeedError(f"SSLBL: {exc}") from exc
        lines = (line for line in io.StringIO(r.text) if line.strip() and not line.startswith("#"))
        out = []
        for row in csv.reader(lines):
            if row:
                reason = row[3].strip() if len(row) > 3 else ""
                out.append(normalize("ja3", row[0], self.confidence, f"sslbl:{reason}"[:128]))
        return dedupe(out)
