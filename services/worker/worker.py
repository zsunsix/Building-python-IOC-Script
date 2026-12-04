"""Worker de detecção.

raw-events -> (IOC + Sigma) -> risk score -> detections / alerts
Cada alerta é gravado no Postgres e, se configurado, indexado no OpenSearch.
"""

import json
import logging
import time

import httpx
from pydantic import ValidationError

from libs.common.cache import build_cache
from libs.common.config import Settings, get_settings
from libs.common.telemetry import setup_tracing
from libs.detection.ioc import IOCEntry, IOCIndex
from libs.detection.pipeline import Detector, analyze, build_detectors, yara_from_event
from libs.detection.sigma_engine import SigmaEngine
from libs.events.bus import TOPIC_ALERTS, TOPIC_DETECTIONS, TOPIC_RAW_EVENTS, EventBus, build_bus
from libs.hunt.store import EventIndexer, EventStore
from libs.schemas.events import Detection, RawEvent
from libs.soar.playbooks import PlaybookRunner, load_playbooks
from libs.storage.db import SessionLocal, engine
from libs.storage.migrate import upgrade_db
from libs.storage.models import DEFAULT_TENANT_ID, IOC, Alert

log = logging.getLogger("xdr.worker")
IOC_REFRESH_SECONDS = 60


def load_iocs() -> IOCIndex:
    with SessionLocal() as db:
        rows = db.query(IOC).all()
        return IOCIndex([IOCEntry(r.value, r.type, r.confidence, r.source, r.tenant_id) for r in rows])


def persist_alert(det: Detection, runner: PlaybookRunner | None = None) -> Alert:
    ev = det.event
    top = max(det.matches, key=lambda m: m.score)
    alert = Alert(
        tenant_id=ev.tenant_id or DEFAULT_TENANT_ID,
        title=f"{top.engine.upper()}: {top.rule}",
        severity=det.severity,
        risk_score=det.risk_score,
        host=ev.host,
        agent_id=ev.agent_id,
        details=json.dumps([m.model_dump() for m in det.matches]),
    )
    with SessionLocal() as db:
        db.add(alert)
        db.commit()
        if runner is not None:
            for entry in runner.run(db, alert, det):
                log.info("SOAR %s / %s: %s", entry["playbook"], entry["action"], entry["result"])
        db.refresh(alert)
        db.expunge(alert)
    return alert


def index_alert(alert: Alert, settings: Settings) -> None:
    if not settings.opensearch_url:
        return
    doc = {
        "alert_id": alert.id,
        "tenant_id": alert.tenant_id,
        "title": alert.title,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "host": alert.host,
        "agent_id": alert.agent_id,
        "created_at": alert.created_at.isoformat(),
    }
    url = f"{settings.opensearch_url}/{settings.opensearch_index}/_doc/{alert.id}"
    try:
        httpx.put(url, json=doc, timeout=5).raise_for_status()
    except httpx.HTTPError as exc:
        log.warning("Falha ao indexar alerta %s no OpenSearch: %s", alert.id, exc)


def handle(
    message: dict,
    iocs: IOCIndex,
    sigma: SigmaEngine,
    bus: EventBus,
    settings: Settings,
    detectors: list[Detector] | None = None,
    runner: PlaybookRunner | None = None,
    indexer: EventIndexer | None = None,
) -> Detection | None:
    try:
        event = RawEvent.model_validate(message)
    except ValidationError as exc:
        log.warning("Evento inválido descartado: %s", exc.errors()[:1])
        return None
    if event.tenant_id is None:
        event.tenant_id = DEFAULT_TENANT_ID
    if indexer is not None:
        indexer.add(event.model_dump(mode="json"))
    det = analyze(event, iocs, sigma, detectors if detectors is not None else [yara_from_event])
    if det is None:
        return None
    bus.publish(TOPIC_DETECTIONS, det.model_dump(mode="json"))
    alert = persist_alert(det, runner)
    index_alert(alert, settings)
    bus.publish(TOPIC_ALERTS, {"alert_id": alert.id, "severity": alert.severity, "host": alert.host})
    log.info("Alerta %s (%s, risco %s) para agente %s", alert.id, alert.severity, alert.risk_score, event.agent_id)
    return det


def run() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    tracer = setup_tracing("xdr-worker", settings.otel_console)
    upgrade_db(engine)
    bus = build_bus(settings)
    sigma = SigmaEngine(settings.sigma_rules_dir)
    detectors = build_detectors(settings, build_cache(settings))
    playbooks = load_playbooks(settings.playbooks_dir)
    runner = PlaybookRunner(playbooks, default_webhook=settings.soar_webhook_url)
    indexer = None
    if settings.opensearch_url:
        store = EventStore(settings.opensearch_url)
        try:
            store.ensure_template()
            indexer = EventIndexer(store)
        except httpx.HTTPError as exc:
            log.warning("OpenSearch indisponível, hunting desativado: %s", exc)
    iocs, loaded_at = load_iocs(), time.monotonic()
    log.info(
        "Worker iniciado: %d IOCs, %d regras Sigma, %d playbooks, hunting %s",
        len(iocs),
        len(sigma.rules),
        len(playbooks),
        "ativo" if indexer else "desativado",
    )

    for message in bus.consume(TOPIC_RAW_EVENTS, group_id="xdr-worker"):
        if indexer is not None:
            indexer.flush_if_due()
        if message is None:  # consumidor ocioso
            continue
        if time.monotonic() - loaded_at > IOC_REFRESH_SECONDS:
            iocs, loaded_at = load_iocs(), time.monotonic()
        with tracer.start_as_current_span("detect"):
            try:
                handle(message, iocs, sigma, bus, settings, detectors, runner, indexer)
            except Exception:
                log.exception("Erro processando evento")


if __name__ == "__main__":
    run()
