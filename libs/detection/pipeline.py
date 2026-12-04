"""Pipeline de detecção: evento bruto -> matches -> risk score."""

from collections.abc import Callable, Iterable
from functools import partial

from libs.common.cache import Cache
from libs.common.config import Settings
from libs.detection.correlation import calculate_risk, severity_for
from libs.detection.dga import detect_dga
from libs.detection.ioc import IOCIndex
from libs.detection.sigma_engine import SigmaEngine
from libs.ml.baseline import HostBaseline
from libs.parsers.suricata import SEVERITY_SCORE
from libs.schemas.events import Detection, Match, RawEvent

Detector = Callable[[RawEvent], list[Match]]


def yara_from_event(event: RawEvent) -> list[Match]:
    """Matches YARA feitos no endpoint pelo agente chegam em `data.yara_matches`."""
    out = []
    for m in event.data.get("yara_matches") or []:
        if not isinstance(m, dict) or not m.get("rule"):
            continue
        try:
            score = max(0, min(int(m.get("score", 70)), 100))
        except (TypeError, ValueError):
            score = 70
        detail = event.data.get("exe") or m.get("description")
        out.append(Match(engine="yara", rule=str(m["rule"])[:200], score=score, detail=detail))
    return out


def ids_from_event(event: RawEvent) -> list[Match]:
    """Alertas de IDS (Suricata) chegam prontos em `data.ids_alert`."""
    alert = event.data.get("ids_alert")
    if not isinstance(alert, dict) or not alert.get("signature"):
        return []
    score = SEVERITY_SCORE.get(alert.get("severity"), 25)
    return [Match(engine="ids", rule=str(alert["signature"])[:200], score=score, detail=alert.get("category"))]


def build_detectors(settings: Settings, cache: Cache) -> list[Detector]:
    """Detectores além de IOC e Sigma, configurados pelo .env."""
    allow = tuple(a.strip().lower() for a in settings.dga_allowlist.split(",") if a.strip())
    detectors: list[Detector] = [
        yara_from_event,
        ids_from_event,
        partial(detect_dga, threshold=settings.dga_threshold, allowlist=allow),
    ]
    if settings.ml_enabled:
        detectors.append(HostBaseline(cache, min_host_events=settings.ml_min_host_events).observe)
    return detectors


def analyze(
    event: RawEvent, iocs: IOCIndex, sigma: SigmaEngine, detectors: Iterable[Detector] = (yara_from_event,)
) -> Detection | None:
    matches = iocs.match_event(event) + sigma.evaluate(event)
    for detect in detectors:
        matches += detect(event)
    if not matches:
        return None
    risk = calculate_risk(matches)
    return Detection(event=event, matches=matches, risk_score=risk, severity=severity_for(risk))
