"""Pipeline de detecção: evento bruto -> matches -> risk score."""

from libs.detection.correlation import calculate_risk, severity_for
from libs.detection.ioc import IOCIndex
from libs.detection.sigma_engine import SigmaEngine
from libs.schemas.events import Detection, Match, RawEvent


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


def analyze(event: RawEvent, iocs: IOCIndex, sigma: SigmaEngine) -> Detection | None:
    matches = iocs.match_event(event) + sigma.evaluate(event) + yara_from_event(event)
    if not matches:
        return None
    risk = calculate_risk(matches)
    return Detection(event=event, matches=matches, risk_score=risk, severity=severity_for(risk))
