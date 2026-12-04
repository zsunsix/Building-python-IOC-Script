from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from pydantic import ValidationError

from app.core.deps import DB, audit, get_bus, require
from app.schemas import AgentIn, AgentOut
from libs.events.bus import TOPIC_RAW_EVENTS, EventBus
from libs.parsers.registry import PARSERS
from libs.schemas.events import RawEvent
from libs.security.rbac import Role
from libs.storage.models import Agent, User

router = APIRouter(tags=["agents"])


@router.get("/agents", response_model=list[AgentOut])
def list_agents(db: DB, user: User = Depends(require(Role.VIEWER))):
    return db.query(Agent).filter_by(tenant_id=user.tenant_id).order_by(Agent.hostname).all()


@router.post("/agents", response_model=AgentOut, status_code=201)
def register_agent(body: AgentIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    agent = db.get(Agent, body.id)
    if agent is not None and agent.tenant_id != user.tenant_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "ID de agente já usado por outro tenant")
    agent = agent or Agent(id=body.id, tenant_id=user.tenant_id)
    agent.hostname, agent.os = body.hostname, body.os
    agent.last_seen = datetime.now(UTC)
    db.add(agent)
    audit(db, user, "agent.register", body.id)
    db.commit()
    return agent


@router.post("/events", status_code=202)
def ingest_events(
    events: list[RawEvent],
    bus: EventBus = Depends(get_bus),
    user: User = Depends(require(Role.ANALYST)),
):
    """Recebe eventos dos agentes e publica no tópico raw-events.

    TODO(hardening): agentes deveriam usar credencial própria (mTLS ou token de agente),
    não um usuário com papel analyst.
    """
    for event in events:
        event.tenant_id = user.tenant_id  # o tenant vem do token, nunca do corpo
        bus.publish(TOPIC_RAW_EVENTS, event.model_dump(mode="json"))
    return {"accepted": len(events)}


@router.post("/ingest/{source}", status_code=202)
def ingest_external(
    source: Literal["sysmon", "silketw", "suricata"],
    records: list[dict[str, Any] | str] = Body(..., max_length=5000),
    agent_id: str = Query(..., min_length=1, max_length=64),
    host: str | None = Query(None, max_length=256),
    bus: EventBus = Depends(get_bus),
    user: User = Depends(require(Role.ANALYST)),
):
    """Recebe telemetria de fontes externas e converte para o formato interno.

    - sysmon: eventos em XML (string) ou JSON do Winlogbeat;
    - silketw: linhas JSON do SilkETW (ETW);
    - suricata: linhas do eve.json (tls/JA3, dns, alert).
    Registros que o parser não reconhece são contados em `skipped`.
    """
    parser = PARSERS[source]
    accepted = skipped = 0
    for record in records:
        parsed = parser(record, agent_id, host)
        if parsed is None:
            skipped += 1
            continue
        try:
            event = RawEvent.model_validate({**parsed, "tenant_id": user.tenant_id})
        except ValidationError:
            skipped += 1
            continue
        bus.publish(TOPIC_RAW_EVENTS, event.model_dump(mode="json"))
        accepted += 1
    return {"accepted": accepted, "skipped": skipped}
