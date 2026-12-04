"""Escolhe o parser pela fonte declarada em POST /ingest/{fonte}."""

from collections.abc import Callable

from libs.parsers.silketw import parse_silketw
from libs.parsers.suricata import parse_suricata
from libs.parsers.sysmon import parse_sysmon

PARSERS: dict[str, Callable[..., dict | None]] = {
    "sysmon": parse_sysmon,
    "silketw": parse_silketw,
    "suricata": parse_suricata,
}
