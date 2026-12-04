from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api import agents, alerts, audit, auth, cases, hunt, intel, iocs, response, tenants
from libs.common.cache import build_cache
from libs.common.config import get_settings
from libs.common.telemetry import setup_tracing
from libs.detection.yara_engine import YaraEngine
from libs.events.bus import build_bus
from libs.security.passwords import hash_password
from libs.security.rbac import Role
from libs.storage.db import SessionLocal, engine
from libs.storage.migrate import upgrade_db
from libs.storage.models import DEFAULT_TENANT_ID, User


def bootstrap_admin() -> None:
    s = get_settings()
    if not (s.admin_username and s.admin_password):
        return
    with SessionLocal() as db:
        if db.query(User).filter_by(username=s.admin_username).first() is None:
            db.add(
                User(
                    username=s.admin_username,
                    password_hash=hash_password(s.admin_password),
                    role=Role.ADMIN.value,
                    tenant_id=DEFAULT_TENANT_ID,
                    is_superuser=True,
                )
            )
            db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    setup_tracing("xdr-api", settings.otel_console)
    upgrade_db(engine)
    bootstrap_admin()
    app.state.bus = build_bus(settings)
    app.state.cache = build_cache(settings)
    app.state.yara = YaraEngine(settings.yara_rules_dir)
    app.state.http = httpx.Client()
    yield
    app.state.http.close()


app = FastAPI(title="XDR Platform", version="0.4.0", lifespan=lifespan)
for r in (
    auth.router,
    tenants.router,
    iocs.router,
    alerts.router,
    cases.router,
    agents.router,
    response.router,
    hunt.router,
    audit.router,
    intel.router,
):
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
