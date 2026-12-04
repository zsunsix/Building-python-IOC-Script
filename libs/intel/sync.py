"""Sincronização dos feeds de threat intelligence para a tabela `iocs`."""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from libs.common.config import Settings
from libs.detection.ioc import IOCEntry
from libs.intel.base import FeedError, IntelFeed
from libs.intel.misp import MISPFeed
from libs.intel.otx import OTXFeed
from libs.intel.sslbl import SSLBLJA3Feed
from libs.intel.taxii import TAXIIFeed
from libs.storage.models import IOC, FeedState

log = logging.getLogger(__name__)
CHUNK = 500


def build_feeds(settings: Settings, client: httpx.Client | None = None) -> list[IntelFeed]:
    feeds: list[IntelFeed] = []
    if settings.misp_url and settings.misp_api_key:
        misp_client = client or httpx.Client(verify=settings.misp_verify_tls)
        feeds.append(MISPFeed(settings.misp_url, settings.misp_api_key, misp_client, settings.misp_confidence))
    client = client or httpx.Client()
    if settings.otx_api_key:
        feeds.append(OTXFeed(settings.otx_api_key, client, settings.otx_confidence))
    if settings.taxii_collection_url:
        feeds.append(
            TAXIIFeed(
                settings.taxii_collection_url,
                client,
                settings.taxii_username,
                settings.taxii_password,
                settings.taxii_confidence,
            )
        )
    if settings.sslbl_ja3_enabled:
        feeds.append(SSLBLJA3Feed(client, settings.sslbl_confidence))
    return feeds


def upsert_iocs(db: Session, entries: list[IOCEntry]) -> tuple[int, int]:
    """Insere IOCs globais (tenant_id nulo) e sobe a confiança dos existentes.

    Devolve (novos, atualizados)."""
    created = updated = 0
    by_type: dict[str, list[IOCEntry]] = {}
    for e in entries:
        by_type.setdefault(e.type, []).append(e)
    for ioc_type, items in by_type.items():
        for i in range(0, len(items), CHUNK):
            chunk = items[i : i + CHUNK]
            existing = {
                row.value: row
                for row in db.scalars(select(IOC).where(IOC.type == ioc_type, IOC.value.in_([e.value for e in chunk])))
            }
            for e in chunk:
                row = existing.get(e.value)
                if row is None:
                    db.add(IOC(value=e.value, type=e.type, confidence=e.confidence, source=e.source))
                    created += 1
                elif e.confidence > row.confidence:
                    row.confidence = e.confidence
                    updated += 1
    db.commit()
    return created, updated


def sync_feed(feed: IntelFeed, session_factory: Callable[[], Session], first_sync_days: int = 30) -> FeedState:
    with session_factory() as db:
        state = db.get(FeedState, feed.name) or FeedState(name=feed.name, last_count=0)
        now = datetime.now(UTC)
        since = state.last_success
        if since is None:
            since = now - timedelta(days=first_sync_days)
        elif since.tzinfo is None:  # SQLite devolve datas sem fuso
            since = since.replace(tzinfo=UTC)
        state.last_run = now
        try:
            entries = feed.fetch(since)
            created, updated = upsert_iocs(db, entries)
            state.last_success, state.last_count, state.last_error = now, len(entries), None
            log.info("Feed %s: %d indicadores (%d novos, %d atualizados)", feed.name, len(entries), created, updated)
        except FeedError as exc:
            db.rollback()
            state.last_error = str(exc)[:2000]
            log.warning("Feed %s falhou: %s", feed.name, exc)
        db.merge(state)
        db.commit()
        return state


def sync_all(settings: Settings, session_factory: Callable[[], Session], client: httpx.Client | None = None):
    return [sync_feed(f, session_factory, settings.intel_first_sync_days) for f in build_feeds(settings, client)]
