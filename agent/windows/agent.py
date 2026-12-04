"""Agente Windows: psutil + Sysmon (opcional, --sysmon).

Com Sysmon, o agente envia criação de processos, conexões, DNS, arquivos e carga de
DLLs com os campos originais do Sysmon, o que dá muito mais contexto às regras Sigma.
Para ETW, use o SilkETW e envie a saída para POST /ingest/silketw.
"""

import sys

from agent.common.runner import main

if __name__ == "__main__":
    extra = None
    if "--sysmon" in sys.argv:
        sys.argv.remove("--sysmon")
        from agent.windows.sysmon_collector import SysmonCollector

        extra = SysmonCollector().collect
    main("windows", extra_collector=extra)
