"""Loop do agente: coleta e envia para a API (POST /events) ou imprime na saída.

Uso:
  python -m agent.linux.agent --once                       # imprime JSON
  XDR_API_URL=http://localhost:8000 XDR_TOKEN=... python -m agent.linux.agent
"""

import argparse
import json
import os
import socket
import time

import httpx

from agent.common.collector import build_events, os_name


def main(expected_os: str) -> None:
    parser = argparse.ArgumentParser(description=f"Agente XDR ({expected_os})")
    parser.add_argument("--agent-id", default=os.getenv("XDR_AGENT_ID", socket.gethostname()))
    parser.add_argument("--interval", type=int, default=int(os.getenv("XDR_INTERVAL", "60")))
    parser.add_argument("--once", action="store_true", help="coleta uma vez e sai")
    args = parser.parse_args()

    if os_name() != expected_os:
        print(f"Aviso: este agente é para {expected_os}, sistema atual é {os_name()}")

    api, token = os.getenv("XDR_API_URL"), os.getenv("XDR_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    while True:
        events = build_events(args.agent_id)
        if api:
            r = httpx.post(f"{api}/events", json=events, headers=headers, timeout=30)
            print(f"{len(events)} eventos enviados: HTTP {r.status_code}")
        else:
            print(json.dumps(events[:20], indent=2, default=str))
            print(f"... {len(events)} eventos coletados (defina XDR_API_URL para enviar)")
        if args.once:
            break
        time.sleep(args.interval)
