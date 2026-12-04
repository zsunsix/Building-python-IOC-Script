"""Armazenamento de eventos para threat hunting (OpenSearch).

Cada tenant tem seu índice `xdr-events-<tenant_id>`, então uma busca nunca atravessa
tenants. O campo `data` usa `flat_object` para aceitar campos arbitrários (Sysmon,
ETW, Suricata) sem explodir o mapeamento.
"""

import json
import logging
import time
from datetime import datetime
from typing import Any

import httpx

log = logging.getLogger(__name__)

TEMPLATE = {
    "index_patterns": ["xdr-events-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic": "false",
            "properties": {
                "event_id": {"type": "keyword"},
                "tenant_id": {"type": "integer"},
                "agent_id": {"type": "keyword"},
                "host": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "process": {"type": "keyword"},
                "command_line": {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 2048}}},
                "remote_ip": {"type": "ip", "ignore_malformed": True},
                "domain": {"type": "keyword"},
                "file_hash": {"type": "keyword"},
                "file_path": {"type": "keyword"},
                "ja3": {"type": "keyword"},
                "data": {"type": "flat_object"},
            },
        },
    },
}


def events_index(tenant_id: int) -> str:
    return f"xdr-events-{int(tenant_id)}"


class EventStore:
    def __init__(self, base_url: str, client: httpx.Client | None = None):
        self.base = base_url.rstrip("/")
        self.http = client or httpx.Client(timeout=30)

    def ensure_template(self) -> None:
        r = self.http.put(f"{self.base}/_index_template/xdr-events", json=TEMPLATE)
        r.raise_for_status()

    def bulk(self, docs: list[dict[str, Any]]) -> int:
        """Indexa uma lista de eventos (cada um com tenant_id). Devolve quantos falharam."""
        if not docs:
            return 0
        lines = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": events_index(d["tenant_id"]), "_id": d["event_id"]}}))
            lines.append(json.dumps(d, default=str))
        r = self.http.post(
            f"{self.base}/_bulk",
            content="\n".join(lines) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
        )
        r.raise_for_status()
        body = r.json()
        if not body.get("errors"):
            return 0
        return sum(1 for item in body.get("items", []) if item.get("index", {}).get("error"))

    def search(
        self, tenant_id: int, query: str, start: datetime | None, end: datetime | None, size: int = 100
    ) -> dict[str, Any]:
        """Busca com sintaxe Lucene (query_string), restrita ao índice do tenant."""
        must: list[dict] = [{"query_string": {"query": query or "*", "default_operator": "AND"}}]
        if start or end:
            rng = {k: v.isoformat() for k, v in (("gte", start), ("lte", end)) if v}
            must.append({"range": {"timestamp": rng}})
        body = {"query": {"bool": {"must": must}}, "size": size, "sort": [{"timestamp": "desc"}]}
        r = self.http.post(f"{self.base}/{events_index(tenant_id)}/_search?ignore_unavailable=true", json=body)
        if r.status_code == 400:
            raise ValueError(r.json().get("error", {}).get("root_cause", [{}])[0].get("reason", "consulta inválida"))
        r.raise_for_status()
        hits = r.json().get("hits", {})
        return {"total": hits.get("total", {}).get("value", 0), "events": [h["_source"] for h in hits.get("hits", [])]}

    def scan(self, tenant_id: int, start: datetime | None, end: datetime | None, limit: int = 10000):
        """Percorre eventos em ordem de tempo (search_after), até `limit`."""
        rng = {k: v.isoformat() for k, v in (("gte", start), ("lte", end)) if v}
        query = {"range": {"timestamp": rng}} if rng else {"match_all": {}}
        body: dict[str, Any] = {
            "query": query,
            "size": min(1000, limit),
            "sort": [{"timestamp": "asc"}, {"event_id": "asc"}],
        }
        seen = 0
        while seen < limit:
            r = self.http.post(f"{self.base}/{events_index(tenant_id)}/_search?ignore_unavailable=true", json=body)
            r.raise_for_status()
            hits = r.json().get("hits", {}).get("hits", [])
            if not hits:
                return
            for h in hits:
                yield h["_source"]
                seen += 1
                if seen >= limit:
                    return
            body["search_after"] = hits[-1]["sort"]


class EventIndexer:
    """Buffer do worker: junta eventos e manda em lote (por tamanho ou tempo)."""

    def __init__(self, store: EventStore, batch_size: int = 200, max_delay: float = 2.0):
        self.store = store
        self.batch_size = batch_size
        self.max_delay = max_delay
        self.buffer: list[dict] = []
        self.last_flush = time.monotonic()

    def add(self, event: dict) -> None:
        self.buffer.append(event)
        if len(self.buffer) >= self.batch_size:
            self.flush()

    def flush_if_due(self) -> None:
        if self.buffer and time.monotonic() - self.last_flush >= self.max_delay:
            self.flush()

    def flush(self) -> None:
        docs, self.buffer = self.buffer, []
        self.last_flush = time.monotonic()
        try:
            failed = self.store.bulk(docs)
            if failed:
                log.warning("%d de %d eventos não foram indexados", failed, len(docs))
        except httpx.HTTPError as exc:
            log.warning("Falha ao indexar %d eventos para hunting: %s", len(docs), exc)
