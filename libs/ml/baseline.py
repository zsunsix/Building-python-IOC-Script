"""Detecção de anomalias por baseline aprendido online (UEBA leve).

Dois modelos, ambos atualizados a cada evento e guardados no cache (Redis em produção):

1. Raridade por host: conta pares (processo pai -> processo filho) e (processo -> porta de
   destino) em cada host. Depois do aquecimento (MIN_HOST_EVENTS eventos no host), um par
   visto pela primeira vez vira detecção de baixo risco. Pega movimentos como
   `winword.exe -> powershell.exe` ou um processo que nunca usou a rede abrindo conexão.

2. Outlier de linha de comando: para cada nome de processo, média e variância (Welford) do
   tamanho e da entropia da linha de comando. Um z-score acima de Z_THRESHOLD, depois de
   MIN_SAMPLES amostras, sinaliza comandos atípicos (payloads codificados, ofuscação).

Os scores são baixos de propósito: sozinhos geram alerta "low", mas somam risco quando
coincidem com IOC, Sigma ou YARA no mesmo evento.
"""

import json
import math
import ntpath
from collections import Counter

from libs.common.cache import Cache
from libs.schemas.events import Match, RawEvent

TTL = 30 * 24 * 3600
MIN_HOST_EVENTS = 500
MIN_SAMPLES = 50
Z_THRESHOLD = 4.0


def _name(path: str | None) -> str | None:
    if not path:
        return None
    return ntpath.basename(path.replace("/", "\\")).lower() or None


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


class HostBaseline:
    def __init__(self, cache: Cache, min_host_events: int = MIN_HOST_EVENTS, min_samples: int = MIN_SAMPLES):
        self.cache = cache
        self.min_host_events = min_host_events
        self.min_samples = min_samples

    def observe(self, event: RawEvent) -> list[Match]:
        host = event.host or event.agent_id
        warmed = self.cache.incr(f"ml:host:{host}:events", TTL) > self.min_host_events
        matches = []

        process = (event.process or _name(event.data.get("exe")) or "").lower() or None
        if event.event_type == "process" and process:
            parent = _name(event.data.get("parent_exe")) or "?"
            if self._first_seen(f"ml:pair:{host}:{parent}>{process}") and warmed:
                matches.append(Match(engine="ml", rule=f"processo raro no host: {parent} -> {process}", score=20))
            if event.command_line:
                matches += self._cmdline_outlier(process, event.command_line)
        elif event.event_type == "network" and process and event.data.get("remote_port"):
            port = event.data["remote_port"]
            if self._first_seen(f"ml:net:{host}:{process}>{port}") and warmed:
                matches.append(Match(engine="ml", rule=f"conexão rara no host: {process} -> porta {port}", score=15))
        return matches

    def _first_seen(self, key: str) -> bool:
        return self.cache.incr(key, TTL) == 1

    def _cmdline_outlier(self, process: str, cmdline: str) -> list[Match]:
        key = f"ml:cmd:{process}"
        stats = json.loads(self.cache.get(key) or '{"n": 0, "mean": [0, 0], "m2": [0, 0]}')
        x = [math.log1p(len(cmdline)), _entropy(cmdline)]
        z = 0.0
        if stats["n"] >= self.min_samples:
            for i in range(2):
                std = math.sqrt(stats["m2"][i] / (stats["n"] - 1)) or 1e-6
                z = max(z, (x[i] - stats["mean"][i]) / max(std, 0.05))
        # Atualiza o modelo (Welford) depois de pontuar, para o outlier não se esconder.
        stats["n"] += 1
        for i in range(2):
            delta = x[i] - stats["mean"][i]
            stats["mean"][i] += delta / stats["n"]
            stats["m2"][i] += delta * (x[i] - stats["mean"][i])
        self.cache.set(key, json.dumps(stats), TTL)
        if z >= Z_THRESHOLD:
            return [Match(engine="ml", rule=f"linha de comando atípica para {process}", score=25, detail=f"z={z:.1f}")]
        return []
