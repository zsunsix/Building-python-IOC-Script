"""Agente Linux (psutil). Para telemetria de rede com JA3, use Suricata + POST /ingest/suricata."""

from agent.common.runner import main

if __name__ == "__main__":
    main("linux")
