"""Coletor Sysmon para o agente Windows (requer Sysmon instalado e pywin32).

Lê o canal Microsoft-Windows-Sysmon/Operational a partir do último EventRecordID visto,
guardado em um arquivo de estado, e converte cada evento com o parser compartilhado.
Precisa rodar como administrador (ou com acesso de leitura ao canal).

Instalação do Sysmon: https://learn.microsoft.com/sysinternals/downloads/sysmon
Uma configuração base recomendada é a do projeto SwiftOnSecurity/sysmon-config.
"""

import re
from pathlib import Path

from libs.parsers.sysmon import parse_sysmon

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
BATCH = 500
MAX_PER_RUN = 20000
_RECORD_ID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")


class SysmonCollector:
    def __init__(self, state_file: str = "sysmon.state", evtlog=None) -> None:
        if evtlog is None:
            import win32evtlog as evtlog  # pywin32, só existe no Windows
        self.evt = evtlog
        self.state = Path(state_file)
        self.last_id = int(self.state.read_text()) if self.state.exists() else 0

    def _query(self):
        xpath = f"*[System[EventRecordID > {self.last_id}]]"
        return self.evt.EvtQuery(CHANNEL, self.evt.EvtQueryChannelPath | self.evt.EvtQueryForwardDirection, xpath)

    def collect(self, agent_id: str) -> list[dict]:
        handle = self._query()
        events: list[dict] = []
        while len(events) < MAX_PER_RUN:
            batch = self.evt.EvtNext(handle, BATCH)
            if not batch:
                break
            for h in batch:
                xml = self.evt.EvtRender(h, self.evt.EvtRenderEventXml)
                if m := _RECORD_ID.search(xml):
                    self.last_id = max(self.last_id, int(m.group(1)))
                if (event := parse_sysmon(xml, agent_id)) is not None:
                    events.append(event)
        self.state.write_text(str(self.last_id))
        return events
