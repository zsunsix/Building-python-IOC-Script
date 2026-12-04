"""Loop do agente: coleta e envia para a API (POST /events) ou imprime na saída.

Uso:
  python -m agent.linux.agent --once                       # imprime JSON
  XDR_API_URL=http://localhost:8000 XDR_TOKEN=... python -m agent.linux.agent
  python -m agent.linux.agent --once --yara-rules rules/yara  # escaneia executáveis com YARA
"""

import argparse
import json
import os
import socket
import time

import httpx

from agent.common.collector import FileScanner, build_events, os_name
from agent.common.response import execute


def main(expected_os: str, extra_collector=None) -> None:
    parser = argparse.ArgumentParser(description=f"Agente XDR ({expected_os})")
    parser.add_argument("--agent-id", default=os.getenv("XDR_AGENT_ID", socket.gethostname()))
    parser.add_argument("--interval", type=int, default=int(os.getenv("XDR_INTERVAL", "60")))
    parser.add_argument("--once", action="store_true", help="coleta uma vez e sai")
    parser.add_argument(
        "--allow-response",
        action="store_true",
        default=os.getenv("XDR_ALLOW_RESPONSE") == "true",
        help="permite executar ações de resposta aprovadas (isolar host, matar processo)",
    )
    parser.add_argument("--no-hash", action="store_true", help="não calcula SHA-256 dos executáveis")
    parser.add_argument(
        "--yara-rules",
        default=os.getenv("XDR_YARA_RULES"),
        help="diretório de regras YARA para escanear os executáveis no endpoint (requer yara-python)",
    )
    args = parser.parse_args()

    scanner = None
    if not args.no_hash:
        yara_engine = None
        if args.yara_rules:
            from libs.detection.yara_engine import YaraEngine

            yara_engine = YaraEngine(args.yara_rules)
            print(f"YARA: {len(yara_engine.files)} arquivo(s) de regras carregado(s)")
        scanner = FileScanner(yara_engine)

    if os_name() != expected_os:
        print(f"Aviso: este agente é para {expected_os}, sistema atual é {os_name()}")

    api, token = os.getenv("XDR_API_URL"), os.getenv("XDR_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    while True:
        events = build_events(args.agent_id, scanner)
        if extra_collector is not None:
            events += extra_collector(args.agent_id)
        if api:
            r = httpx.post(f"{api}/events", json=events, headers=headers, timeout=30)
            print(f"{len(events)} eventos enviados: HTTP {r.status_code}")
            process_responses(api, headers, args.agent_id, args.allow_response)
        else:
            print(json.dumps(events[:20], indent=2, default=str))
            print(f"... {len(events)} eventos coletados (defina XDR_API_URL para enviar)")
        if args.once:
            break
        time.sleep(args.interval)


def process_responses(api: str, headers: dict, agent_id: str, allowed: bool) -> None:
    """Busca ações aprovadas para este agente, executa e devolve o resultado."""
    try:
        r = httpx.get(f"{api}/response/agent/{agent_id}/pending", headers=headers, timeout=30)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        print(f"Falha ao buscar ações de resposta: {exc}")
        return
    for action in r.json():
        ok, output = execute(action, api, allowed)
        print(f"Ação {action['id']} {action['action']}: {'ok' if ok else 'falhou'} - {output}")
        httpx.post(
            f"{api}/response/actions/{action['id']}/result",
            json={"success": ok, "output": output},
            headers=headers,
            timeout=30,
        )
