"""Parser da saída JSON do SilkETW (coletor de ETW para Windows).

O SilkETW (https://github.com/mandiant/SilkETW) assina provedores ETW e grava um JSON
por evento. Mapeamos os provedores mais úteis para detecção; os demais viram eventos
genéricos `etw` com todos os campos em `data`, ainda pesquisáveis por Sigma.
"""

import ntpath
from typing import Any

PROVIDERS = {
    "microsoft-windows-kernel-process": "process",
    "microsoft-windows-dns-client": "dns",
    "microsoft-windows-powershell": "powershell_script",
    "microsoft-windows-kernel-network": "network",
    "microsoft-windows-threat-intelligence": "threat_intel",
}


def parse_silketw(record: dict, agent_id: str, host: str | None = None) -> dict | None:
    if not isinstance(record, dict) or "ProviderName" not in record:
        return None
    provider = str(record.get("ProviderName", ""))
    fields: dict[str, Any] = dict(record.get("XmlEventData") or {})
    data = {
        **fields,
        "os": "windows",
        "etw_provider": provider,
        "etw_event": record.get("EventName"),
        "pid": record.get("ProcessID"),
    }
    event = {
        "agent_id": agent_id,
        "host": host,
        "event_type": PROVIDERS.get(provider.lower(), "etw"),
        "process": record.get("ProcessName") or None,
        "data": data,
    }
    kind = event["event_type"]
    if kind == "process":
        image = fields.get("ImageName")
        if image:
            data["exe"] = image
            event["process"] = ntpath.basename(image)
        event["command_line"] = fields.get("CommandLine")
    elif kind == "dns":
        event["domain"] = (fields.get("QueryName") or "").lower() or None
    elif kind == "network":
        event["remote_ip"] = fields.get("daddr")
        data["remote_port"] = fields.get("dport")
    matches = record.get("YaraMatch") or []
    if matches:
        data["yara_matches"] = [{"rule": str(m), "score": 70} for m in matches]
    return event
