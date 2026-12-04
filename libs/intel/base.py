"""Base dos conectores de threat intelligence.

Cada feed devolve uma lista de IOCEntry normalizada (tipos: ip, domain, hash, ja3), que o
serviço de sincronização grava na tabela `iocs`.
"""

import ipaddress
import logging
import re
from datetime import datetime
from typing import Protocol

from libs.detection.ioc import IOCEntry

log = logging.getLogger(__name__)

_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class FeedError(Exception):
    """Falha de rede, autenticação ou formato em um feed."""


class IntelFeed(Protocol):
    name: str

    def fetch(self, since: datetime | None) -> list[IOCEntry]: ...


def normalize(ioc_type: str, value: str, confidence: int, source: str) -> IOCEntry | None:
    """Valida e normaliza um indicador. Devolve None se o valor não for do tipo informado."""
    value = (value or "").strip().lower()
    if ioc_type == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            return None
    elif ioc_type == "domain":
        value = value.rstrip(".")
        if not _DOMAIN_RE.match(value):
            return None
    elif ioc_type == "hash":
        if not _HASH_RE.match(value):
            return None
    elif ioc_type == "ja3":
        if not re.fullmatch(r"[0-9a-f]{32}", value):
            return None
    else:
        return None
    return IOCEntry(value=value, type=ioc_type, confidence=max(0, min(confidence, 100)), source=source)


def dedupe(entries: list[IOCEntry | None]) -> list[IOCEntry]:
    """Remove nulos e duplicados, mantendo a maior confiança por (tipo, valor)."""
    best: dict[tuple[str, str], IOCEntry] = {}
    for e in entries:
        if e is None:
            continue
        key = (e.type, e.value)
        if key not in best or e.confidence > best[key].confidence:
            best[key] = e
    return list(best.values())
