"""Sigma engine. STUB da Fase 1.

Suporta só um subconjunto mínimo de Sigma, o suficiente para testar o pipeline:
  - um bloco `detection.selection` com campos e valores (string ou lista);
  - modificadores `|contains`, `|endswith`, `|startswith`;
  - `condition: selection`.
Qualquer outra coisa (vários blocos, `and/or/not`, agregações) é ignorada com aviso.
A Fase 2 deve substituir isso por pySigma.
"""

import logging
from pathlib import Path

import yaml

from libs.schemas.events import Match, RawEvent

log = logging.getLogger(__name__)

LEVEL_SCORE = {"informational": 5, "low": 20, "medium": 40, "high": 70, "critical": 90}


def _field_matches(actual, modifier: str | None, expected) -> bool:
    if actual is None:
        return False
    actual = str(actual).lower()
    options = expected if isinstance(expected, list) else [expected]
    for opt in options:
        opt = str(opt).lower()
        if modifier == "contains" and opt in actual:
            return True
        if modifier == "endswith" and actual.endswith(opt):
            return True
        if modifier == "startswith" and actual.startswith(opt):
            return True
        if modifier is None and actual == opt:
            return True
    return False


class SigmaEngine:
    def __init__(self, rules_dir: str) -> None:
        self.rules: list[dict] = []
        for path in sorted(Path(rules_dir).glob("*.yml")):
            rule = yaml.safe_load(path.read_text())
            det = rule.get("detection", {})
            if det.get("condition") != "selection" or "selection" not in det:
                log.warning("Regra Sigma ignorada (não suportada pelo stub): %s", path.name)
                continue
            self.rules.append(rule)

    def evaluate(self, event: RawEvent) -> list[Match]:
        flat = {**event.data, **event.model_dump(exclude={"data"})}
        matches = []
        for rule in self.rules:
            selection = rule["detection"]["selection"]
            ok = True
            for key, expected in selection.items():
                field, _, modifier = key.partition("|")
                if not _field_matches(flat.get(field), modifier or None, expected):
                    ok = False
                    break
            if ok:
                matches.append(
                    Match(
                        engine="sigma",
                        rule=rule.get("title", "sigma-rule"),
                        score=LEVEL_SCORE.get(rule.get("level", "medium"), 40),
                    )
                )
        return matches
