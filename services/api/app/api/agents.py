from datetime import UTC, datetime

from fastapi import APIRouter, Depends

from app.core.deps import DB, audit, get_bus, require
from app.schemas import AgentIn, AgentOut
from libs.events.bus import TOPIC_RAW_EVENTS, EventBus
from libs.schemas.events import RawEvent
from libs.security.rbac import Role
from libs.storage.models import Agent, User

router = APIRouter(tags=["agents"])


@router.get("/agents", response_model=list[AgentOut])
def list_agents(db: DB, _: User = Depends(require(Role.VIEWER))):
    return db.query(Agent).order_by(Agent.hostname).all()


@router.post("/agents", response_model=AgentOut, status_code=201)
def register_agent(body: AgentIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    agent = db.get(Agent, body.id) or Agent(id=body.id)
    agent.hostname, agent.os = body.hostname, body.os
    agent.last_seen = datetime.now(UTC)
    db.add(agent)
    audit(db, user.username, "agent.register", body.id)
    db.commit()
    return agent


@router.post("/events", status_code=202)
def ingest_events(
    events: list[RawEvent],
    bus: EventBus = Depends(get_bus),
    _: User = Depends(require(Role.ANALYST)),
):
    """Recebe eventos dos agentes e publica no tópico raw-events.

    TODO(hardening): agentes deveriam usar credencial própria (mTLS ou token de agente),
    não um usuário com papel analyst.
    """
    for event in events:
        bus.publish(TOPIC_RAW_EVENTS, event.model_dump(mode="json"))
    return {"accepted": len(events)}
