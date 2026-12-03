"""Coletores psutil compartilhados pelos agentes (MVP: snapshot, sem ETW/eBPF)."""

import platform
import socket

import psutil


def collect_processes() -> list[dict]:
    procs = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "username"]):
        info = p.info
        cmd = info.get("cmdline") or []
        procs.append(
            {"pid": info["pid"], "name": info.get("name"), "cmdline": " ".join(cmd), "user": info.get("username")}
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


def build_events(agent_id: str) -> list[dict]:
    host = socket.gethostname()
    events = [
        {
            "agent_id": agent_id,
            "host": host,
            "event_type": "process",
            "process": p["name"],
            "command_line": p["cmdline"],
            "data": {"pid": p["pid"], "user": p["user"]},
        }
        for p in collect_processes()
    ]
    events += [
        {
            "agent_id": agent_id,
            "host": host,
            "event_type": "network",
            "remote_ip": c["remote_ip"],
            "data": {"pid": c["pid"], "remote_port": c["remote_port"], "status": c["status"]},
        }
        for c in collect_connections()
    ]
    return events


def os_name() -> str:
    return {"Windows": "windows", "Darwin": "macos"}.get(platform.system(), "linux")
