"""Pipeline de detecção: evento bruto -> matches -> risk score."""

from libs.detection.correlation import calculate_risk, severity_for
from libs.detection.ioc import IOCIndex
from libs.detection.sigma_engine import SigmaEngine
from libs.schemas.events import Detection, RawEvent


def analyze(event: RawEvent, iocs: IOCIndex, sigma: SigmaEngine) -> Detection | None:
    matches = iocs.match_event(event) + sigma.evaluate(event)
    if not matches:
        return None
    risk = calculate_risk(matches)
    return Detection(event=event, matches=matches, risk_score=risk, severity=severity_for(risk))
