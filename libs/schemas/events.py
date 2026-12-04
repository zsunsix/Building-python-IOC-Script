"""Esquemas de eventos que trafegam no barramento."""

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(UTC)


class RawEvent(BaseModel):
    """Evento bruto enviado por um agente (tópico raw-events)."""

    event_id: str = Field(default_factory=lambda: uuid4().hex)
    agent_id: str
    tenant_id: int | None = None  # definido pela API a partir do token; nunca confie no agente
    host: str | None = None
    event_type: str  # process | network | file | dns ...
    timestamp: datetime = Field(default_factory=_now)
    # Campos observáveis comuns. Ficam opcionais para aceitar qualquer tipo de evento.
    process: str | None = None
    command_line: str | None = None
    remote_ip: str | None = None
    domain: str | None = None
    file_hash: str | None = None
    file_path: str | None = None
    ja3: str | None = None  # fingerprint TLS do cliente (MD5 de 32 hex)
    data: dict[str, Any] = Field(default_factory=dict)


class Match(BaseModel):
    """Uma detecção individual (IOC, YARA ou Sigma)."""

    engine: str  # ioc | yara | sigma | virustotal | dga | ml
    rule: str
    score: int = Field(ge=0, le=100)
    detail: str | None = None


class Detection(BaseModel):
    """Resultado da análise de um evento (tópico detections)."""

    event: RawEvent
    matches: list[Match]
    risk_score: int
    severity: str
