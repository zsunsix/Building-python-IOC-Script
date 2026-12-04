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
from libs.schemas.events import Detection, RawEvent
from libs.storage.db import Base, SessionLocal, engine
from libs.storage.models import IOC, Alert

log = logging.getLogger("xdr.worker")
IOC_REFRESH_SECONDS = 60


def load_iocs() -> IOCIndex:
    with SessionLocal() as db:
        rows = db.query(IOC).all()
        return IOCIndex([IOCEntry(r.value, r.type, r.confidence, r.source) for r in rows])


def persist_alert(det: Detection) -> Alert:
    ev = det.event
    top = max(det.matches, key=lambda m: m.score)
    alert = Alert(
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
    return alert


def index_alert(alert: Alert, settings: Settings) -> None:
    if not settings.opensearch_url:
        return
    doc = {
        "alert_id": alert.id,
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
) -> Detection | None:
    try:
        event = RawEvent.model_validate(message)
    except ValidationError as exc:
        log.warning("Evento inválido descartado: %s", exc.errors()[:1])
        return None
    det = analyze(event, iocs, sigma, detectors if detectors is not None else [yara_from_event])
    if det is None:
        return None
    bus.publish(TOPIC_DETECTIONS, det.model_dump(mode="json"))
    alert = persist_alert(det)
    index_alert(alert, settings)
    bus.publish(TOPIC_ALERTS, {"alert_id": alert.id, "severity": alert.severity, "host": alert.host})
    log.info("Alerta %s (%s, risco %s) para agente %s", alert.id, alert.severity, alert.risk_score, event.agent_id)
    return det


def run() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    tracer = setup_tracing("xdr-worker", settings.otel_console)
    Base.metadata.create_all(engine)
    bus = build_bus(settings)
    sigma = SigmaEngine(settings.sigma_rules_dir)
    detectors = build_detectors(settings, build_cache(settings))
    iocs, loaded_at = load_iocs(), time.monotonic()
    log.info("Worker iniciado: %d IOCs, %d regras Sigma", len(iocs), len(sigma.rules))

    for message in bus.consume(TOPIC_RAW_EVENTS, group_id="xdr-worker"):
        if time.monotonic() - loaded_at > IOC_REFRESH_SECONDS:
            iocs, loaded_at = load_iocs(), time.monotonic()
        with tracer.start_as_current_span("detect"):
            try:
                handle(message, iocs, sigma, bus, settings, detectors)
            except Exception:
                log.exception("Erro processando evento")


if __name__ == "__main__":
    run()
