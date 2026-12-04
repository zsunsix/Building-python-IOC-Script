"""Parser de eventos Sysmon (Microsoft-Windows-Sysmon/Operational).

Aceita três formatos:
  - XML de um evento (saída de EvtRender / wevtutil qe /f:xml);
  - JSON no formato do Winlogbeat ({"winlog": {"event_id": 1, "event_data": {...}}});
  - dicionário plano com "EventID" e os campos do evento.

Os campos originais do Sysmon (Image, CommandLine, ParentImage, ...) ficam em `data`,
então regras Sigma escritas para Sysmon funcionam sem tradução.
"""

import ntpath
from typing import Any

from defusedxml import ElementTree

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

EVENT_TYPES = {
    1: "process",
    3: "network",
    5: "process_end",
    7: "image_load",
    8: "remote_thread",
    10: "process_access",
    11: "file",
    12: "registry",
    13: "registry",
    15: "file_stream",
    22: "dns",
    23: "file_delete",
}


def parse_hashes(value: str | None) -> dict[str, str]:
    """'SHA1=AB..,MD5=CD..,SHA256=EF..' -> {'sha1': 'ab..', ...}"""
    out = {}
    for part in (value or "").split(","):
        algo, _, digest = part.partition("=")
        if digest:
            out[algo.strip().lower()] = digest.strip().lower()
    return out


def _from_xml(xml: str) -> tuple[int, str | None, dict[str, Any]]:
    root = ElementTree.fromstring(xml)
    system = root.find(f"{NS}System")
    event_id = int(system.findtext(f"{NS}EventID"))
    computer = system.findtext(f"{NS}Computer")
    fields = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data") if d.get("Name")}
    return event_id, computer, fields


def _split(record: str | dict) -> tuple[int, str | None, dict[str, Any]]:
    if isinstance(record, str):
        return _from_xml(record)
    if "winlog" in record:
        w = record["winlog"]
        return int(w["event_id"]), w.get("computer_name"), dict(w.get("event_data") or {})
    fields = {k: v for k, v in record.items() if k not in ("EventID", "Computer")}
    return int(record["EventID"]), record.get("Computer"), fields


def parse_sysmon(record: str | dict, agent_id: str, host: str | None = None) -> dict | None:
    """Converte um evento Sysmon em um dicionário compatível com RawEvent."""
    try:
        event_id, computer, f = _split(record)
    except (KeyError, ValueError, TypeError, AttributeError, ElementTree.ParseError):
        return None

    hashes = parse_hashes(f.get("Hashes") or f.get("Hash"))
    image = f.get("Image") or f.get("SourceImage")
    data = {**f, "os": "windows", "sysmon_event_id": event_id, "exe": image}
    event = {
        "agent_id": agent_id,
        "host": host or computer,
        "event_type": EVENT_TYPES.get(event_id, f"sysmon_{event_id}"),
        "process": ntpath.basename(image) if image else None,
        "file_hash": hashes.get("sha256") or hashes.get("sha1") or hashes.get("md5"),
        "data": data,
    }
    if event_id == 1:
        event["command_line"] = f.get("CommandLine")
        data.update(
            parent_exe=f.get("ParentImage"),
            parent_command_line=f.get("ParentCommandLine"),
            user=f.get("User"),
            pid=f.get("ProcessId"),
        )
    elif event_id == 3:
        event["remote_ip"] = f.get("DestinationIp")
        event["domain"] = f.get("DestinationHostname") or None
        data["remote_port"] = _int(f.get("DestinationPort"))
    elif event_id == 22:
        event["domain"] = (f.get("QueryName") or "").lower() or None
    elif event_id in (7, 11, 15, 23):
        event["file_path"] = f.get("ImageLoaded") or f.get("TargetFilename")
    return event


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
