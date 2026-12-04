"""Sigma engine (Fase 2).

As regras são lidas e validadas pelo pySigma, que entrega a condição já resolvida em uma
árvore (AND / OR / NOT, `1 of`, `all of`, curingas). Este módulo avalia essa árvore
diretamente sobre cada evento, em vez de converter a regra para a linguagem de um SIEM.

Suportado: condições completas, curingas `*` e `?`, modificadores contains, startswith,
endswith, all, re (com flags i/m/s), cidr, windash, exists, gt/gte/lt/lte, fieldref,
cased, valores nulos e buscas por palavra-chave. Não suportado (regra é ignorada com
aviso): correlações e agregações (`count() by`), e placeholders `%var%`.
"""

import ipaddress
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from libs.schemas.events import Match, RawEvent

log = logging.getLogger(__name__)

LEVEL_SCORE = {"informational": 5, "low": 20, "medium": 40, "high": 70, "critical": 90}

# Campos Sigma (padrão Sysmon/Windows) -> chaves do evento XDR, em ordem de preferência.
FIELD_MAP: dict[str, tuple[str, ...]] = {
    "image": ("exe", "image", "process"),
    "originalfilename": ("process",),
    "commandline": ("command_line",),
    "parentimage": ("parent_exe", "parent_image", "parent_process"),
    "parentcommandline": ("parent_command_line",),
    "user": ("user",),
    "destinationip": ("remote_ip",),
    "destinationport": ("remote_port",),
    "destinationhostname": ("domain",),
    "queryname": ("domain",),
    "hashes": ("file_hash",),
    "sha256": ("file_hash",),
    "md5": ("file_hash",),
    "targetfilename": ("file_path",),
}

_RE_FLAGS = {
    SigmaRegularExpressionFlag.IGNORECASE: re.IGNORECASE,
    SigmaRegularExpressionFlag.MULTILINE: re.MULTILINE,
    SigmaRegularExpressionFlag.DOTALL: re.DOTALL,
}


def flatten_event(event: RawEvent) -> dict[str, Any]:
    """Evento -> dicionário plano com chaves em minúsculas (data.* fica no primeiro nível)."""
    flat = {k.lower(): v for k, v in event.data.items()}
    flat.update({k.lower(): v for k, v in event.model_dump(exclude={"data"}).items() if v is not None})
    return flat


def _lookup(flat: dict[str, Any], field: str) -> Any:
    key = field.lower()
    if key in flat:
        return flat[key]
    for alias in FIELD_MAP.get(key, ()):
        if flat.get(alias) is not None:
            return flat[alias]
    return None


@lru_cache(maxsize=4096)
def _string_regex(parts: tuple, case_sensitive: bool) -> re.Pattern:
    out = []
    for p in parts:
        if p is SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif p is SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(p, str):
            out.append(re.escape(p))
        else:  # placeholder não resolvido: nunca casa
            return re.compile(r"(?!)")
    return re.compile("".join(out), 0 if case_sensitive else re.IGNORECASE | re.DOTALL)


def _value_matches(actual: Any, expected: Any, flat: dict[str, Any]) -> bool:
    if isinstance(expected, SigmaExpansion):
        return any(_value_matches(actual, v, flat) for v in expected.values)
    if isinstance(expected, SigmaExists):
        return (actual is not None) == expected.exists
    if isinstance(expected, SigmaNull):
        return actual is None or actual == ""
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(_value_matches(a, expected, flat) for a in actual)
    if isinstance(expected, SigmaString):
        cased = isinstance(expected, SigmaCasedString)
        return bool(_string_regex(tuple(expected.s), cased).fullmatch(str(actual)))
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for f in expected.flags:
            flags |= _RE_FLAGS.get(f, 0)
        return re.search(expected.regexp.original, str(actual), flags) is not None
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual)) in expected.network
        except ValueError:
            return False
    if isinstance(expected, SigmaNumber):
        try:
            return float(actual) == float(expected.number)
        except (TypeError, ValueError):
            return str(actual) == str(expected.number)
    if isinstance(expected, SigmaBool):
        return str(actual).lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaCompareExpression):
        try:
            a, b = float(actual), float(expected.number.number)
        except (TypeError, ValueError):
            return False
        return {
            CompareOperators.LT: a < b,
            CompareOperators.LTE: a <= b,
            CompareOperators.GT: a > b,
            CompareOperators.GTE: a >= b,
        }[expected.op]
    if isinstance(expected, SigmaFieldReference):
        return str(actual).lower() == str(_lookup(flat, expected.field) or "").lower()
    log.debug("Tipo de valor Sigma não suportado: %s", type(expected).__name__)
    return False


def _eval(node: Any, flat: dict[str, Any]) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval(a, flat) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, flat) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], flat)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _value_matches(_lookup(flat, node.field), node.value, flat)
    if isinstance(node, ConditionValueExpression):  # palavra-chave: procura em qualquer campo
        return any(_value_matches(v, node.value, flat) for v in flat.values() if isinstance(v, str))
    log.debug("Nó de condição Sigma não suportado: %s", type(node).__name__)
    return False


class CompiledRule:
    def __init__(self, rule: SigmaRule, source: str) -> None:
        self.rule = rule
        self.source = source
        self.title = rule.title
        self.level = rule.level.name.lower() if rule.level else "medium"
        self.score = LEVEL_SCORE.get(self.level, 40)
        self.product = (rule.logsource.product or "").lower() or None
        self.conditions = [c.parsed for c in rule.detection.parsed_condition]

    def matches(self, flat: dict[str, Any]) -> bool:
        # Regra de Windows não roda em evento de Linux (quando o agente informa o sistema).
        event_os = str(flat.get("os") or "").lower()
        if self.product and event_os and self.product != event_os:
            return False
        return any(_eval(c, flat) for c in self.conditions)


class SigmaEngine:
    def __init__(self, rules_dir: str) -> None:
        self.rules: list[CompiledRule] = []
        for path in sorted(Path(rules_dir).rglob("*.yml")):
            self.load(path.read_text(), str(path))

    def load(self, yaml_text: str, source: str = "<inline>") -> int:
        """Carrega uma ou mais regras de um YAML. Devolve quantas foram aceitas."""
        try:
            collection = SigmaCollection.from_yaml(yaml_text)
        except SigmaError as exc:
            log.warning("Regra Sigma inválida em %s: %s", source, exc)
            return 0
        loaded = 0
        for rule in collection.rules:
            if not isinstance(rule, SigmaRule):
                log.warning("Correlação Sigma ainda não suportada: %s (%s)", rule.title, source)
                continue
            try:
                self.rules.append(CompiledRule(rule, source))
                loaded += 1
            except SigmaError as exc:
                log.warning("Regra Sigma ignorada %s (%s): %s", rule.title, source, exc)
        return loaded

    def evaluate(self, event: RawEvent) -> list[Match]:
        flat = flatten_event(event)
        return [
            Match(engine="sigma", rule=r.title, score=r.score, detail=str(r.rule.id) if r.rule.id else None)
            for r in self.rules
            if r.matches(flat)
        ]
