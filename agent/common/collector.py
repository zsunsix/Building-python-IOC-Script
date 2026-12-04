"""Coletores psutil compartilhados pelos agentes.

Fase 2: cada executável de processo em execução é identificado por SHA-256 (cruzado com
IOCs de hash no servidor) e, se houver regras YARA locais, escaneado no próprio endpoint.
Resultados ficam em cache por (caminho, mtime, tamanho), então cada binário é lido uma vez.
"""

import hashlib
import os
import platform
import socket

import psutil

MAX_HASH_BYTES = 128 * 1024 * 1024


def os_name() -> str:
    return {"Windows": "windows", "Darwin": "macos"}.get(platform.system(), "linux")


class FileScanner:
    def __init__(self, yara_engine=None) -> None:
        self.yara = yara_engine
        self._cache: dict[tuple[str, int, int], tuple[str | None, list[dict]]] = {}

    def inspect(self, path: str | None) -> tuple[str | None, list[dict]]:
        if not path:
            return None, []
        try:
            st = os.stat(path)
        except OSError:
            return None, []
        key = (path, int(st.st_mtime), st.st_size)
        if key in self._cache:
            return self._cache[key]
        sha256 = _sha256(path) if st.st_size <= MAX_HASH_BYTES else None
        matches = []
        if self.yara is not None and self.yara.enabled:
            matches = [{"rule": m.rule, "score": m.score, "description": m.detail} for m in self.yara.scan_file(path)]
        self._cache[key] = (sha256, matches)
        return sha256, matches


def _sha256(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def collect_processes() -> list[dict]:
    procs = []
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
        info = p.info
        procs.append(
            {
                "pid": info["pid"],
                "ppid": info.get("ppid"),
                "name": info.get("name"),
                "exe": info.get("exe"),
                "cmdline": " ".join(info.get("cmdline") or []),
                "user": info.get("username"),
            }
        )
    return procs


def collect_connections() -> list[dict]:
    """Conexões de rede com destino remoto. Pode exigir privilégios (root/admin)."""
    conns = []
    try:
        items = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return conns
    for c in items:
        if c.raddr:
            conns.append({"pid": c.pid, "remote_ip": c.raddr.ip, "remote_port": c.raddr.port, "status": c.status})
    return conns


def build_events(agent_id: str, scanner: FileScanner | None = None) -> list[dict]:
    host, system = socket.gethostname(), os_name()
    procs = collect_processes()
    by_pid = {p["pid"]: p for p in procs}
    events = []
    for p in procs:
        parent = by_pid.get(p["ppid"]) or {}
        data = {
            "pid": p["pid"],
            "ppid": p["ppid"],
            "user": p["user"],
            "exe": p["exe"],
            "parent_exe": parent.get("exe"),
            "parent_command_line": parent.get("cmdline"),
            "os": system,
        }
        sha256 = None
        if scanner is not None:
            sha256, yara_matches = scanner.inspect(p["exe"])
            if yara_matches:
                data["yara_matches"] = yara_matches
        events.append(
            {
                "agent_id": agent_id,
                "host": host,
                "event_type": "process",
                "process": p["name"],
                "command_line": p["cmdline"],
                "file_hash": sha256,
                "data": data,
            }
        )
    for c in collect_connections():
        proc = by_pid.get(c["pid"]) or {}
        events.append(
            {
                "agent_id": agent_id,
                "host": host,
                "event_type": "network",
                "process": proc.get("name"),
                "remote_ip": c["remote_ip"],
                "data": {
                    "pid": c["pid"],
                    "exe": proc.get("exe"),
                    "remote_port": c["remote_port"],
                    "status": c["status"],
                    "os": system,
                },
            }
        )
    return events
