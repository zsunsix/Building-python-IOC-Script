"""Correlação: transforma as detecções de um evento em risk score e severidade."""

from libs.schemas.events import Match


def calculate_risk(matches: list[Match]) -> int:
    return min(sum(m.score for m in matches), 100)


def severity_for(risk: int) -> str:
    if risk >= 80:
        return "critical"
    if risk >= 60:
        return "high"
    if risk >= 30:
        return "medium"
    if risk > 0:
        return "low"
    return "info"
