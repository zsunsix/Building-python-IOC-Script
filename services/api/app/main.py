from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api import agents, alerts, audit, auth, intel, iocs
from libs.common.cache import build_cache
from libs.common.config import get_settings
from libs.common.telemetry import setup_tracing
from libs.detection.yara_engine import YaraEngine
from libs.events.bus import build_bus
from libs.security.passwords import hash_password
from libs.security.rbac import Role
from libs.storage.db import Base, SessionLocal, engine
from libs.storage.models import User


def bootstrap_admin() -> None:
    s = get_settings()
    if not (s.admin_username and s.admin_password):
        return
    with SessionLocal() as db:
        if db.query(User).filter_by(username=s.admin_username).first() is None:
            db.add(
                User(username=s.admin_username, password_hash=hash_password(s.admin_password), role=Role.ADMIN.value)
            )
            db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    setup_tracing("xdr-api", settings.otel_console)
    # Fase 1: create_all. Ao estabilizar o schema, trocar por migrações Alembic.
    Base.metadata.create_all(engine)
    bootstrap_admin()
    app.state.bus = build_bus(settings)
    app.state.cache = build_cache(settings)
    app.state.yara = YaraEngine(settings.yara_rules_dir)
    app.state.http = httpx.Client()
    yield
    app.state.http.close()


app = FastAPI(title="XDR Platform", version="0.2.0", lifespan=lifespan)
for r in (auth.router, iocs.router, alerts.router, agents.router, audit.router, intel.router):
    app.include_router(r)


@app.get("/health", tags=["ops"])
def health():
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "database": db_ok}
