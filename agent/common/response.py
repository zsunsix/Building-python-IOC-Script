"""Execução de ações de resposta no endpoint (SOAR).

Desligado por padrão: o agente só executa algo com `--allow-response`. Mesmo ligado:
- kill_process confere se o PID ainda é o mesmo executável (evita matar um processo que
  reutilizou o PID) e recusa processos críticos do sistema e o próprio agente;
- isolate_host bloqueia todo o tráfego exceto loopback e a API do XDR, para o agente
  continuar recebendo o comando de desfazer (unisolate_host).
"""

import ipaddress
import os
import platform
import shutil
import socket

# Comandos fixos, executados sem shell.
import subprocess  # nosec B404
from urllib.parse import urlparse

import psutil

PROTECTED = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "services.exe",
    "svchost.exe", "init", "systemd", "launchd", "kernel_task", "sshd",
}  # fmt: skip
WIN_RULE = "XDR-Isolation-Allow-API"
LINUX_CHAIN = "XDR_ISOLATE"


class ActionError(Exception):
    pass


def _run(cmd: list[str]) -> str:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise ActionError(f"comando não encontrado: {cmd[0]}")
    proc = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=30, check=False)  # nosec B603
    if proc.returncode != 0:
        raise ActionError(f"{' '.join(cmd)} -> {proc.returncode}: {proc.stderr.strip()[:500]}")
    return proc.stdout.strip()


def api_addresses(api_url: str) -> list[str]:
    host = urlparse(api_url).hostname or ""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})


def kill_process(params: dict) -> str:
    pid = int(params["pid"])
    if pid <= 4 or pid == os.getpid():
        raise ActionError(f"PID {pid} protegido")
    try:
        proc = psutil.Process(pid)
        name, exe = (proc.name() or "").lower(), proc.exe()
    except psutil.NoSuchProcess:
        return f"processo {pid} já não existe"
    if name in PROTECTED:
        raise ActionError(f"processo protegido: {name}")
    expected = params.get("exe")
    if expected and exe and os.path.normcase(expected) != os.path.normcase(exe):
        raise ActionError(f"PID {pid} agora é {exe}, não {expected}: nada foi feito")
    proc.kill()
    proc.wait(timeout=10)
    return f"processo {pid} ({name}) encerrado"


def isolate_host(api_url: str, system: str | None = None) -> str:
    system = system or platform.system()
    allow = api_addresses(api_url)
    if system == "Windows":
        _run(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"])
        _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE}", "dir=out", "action=allow",
              f"remoteip={','.join(allow)}"])  # fmt: skip
        return f"host isolado (liberado: {', '.join(allow)})"
    if system == "Linux":
        _run(["iptables", "-N", LINUX_CHAIN])
        _run(["iptables", "-A", LINUX_CHAIN, "-o", "lo", "-j", "ACCEPT"])
        _run(["iptables", "-A", LINUX_CHAIN, "-i", "lo", "-j", "ACCEPT"])
        for ip in allow:
            _run(["iptables", "-A", LINUX_CHAIN, "-d", ip, "-j", "ACCEPT"])
            _run(["iptables", "-A", LINUX_CHAIN, "-s", ip, "-j", "ACCEPT"])
        _run(["iptables", "-A", LINUX_CHAIN, "-j", "DROP"])
        _run(["iptables", "-I", "INPUT", "1", "-j", LINUX_CHAIN])
        _run(["iptables", "-I", "OUTPUT", "1", "-j", LINUX_CHAIN])
        return f"host isolado (liberado: {', '.join(allow)})"
    raise ActionError(f"isolamento não suportado em {system}")


def unisolate_host(system: str | None = None) -> str:
    system = system or platform.system()
    if system == "Windows":
        _run(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE}"])
        return "isolamento removido"
    if system == "Linux":
        _run(["iptables", "-D", "INPUT", "-j", LINUX_CHAIN])
        _run(["iptables", "-D", "OUTPUT", "-j", LINUX_CHAIN])
        _run(["iptables", "-F", LINUX_CHAIN])
        _run(["iptables", "-X", LINUX_CHAIN])
        return "isolamento removido"
    raise ActionError(f"isolamento não suportado em {system}")


def execute(action: dict, api_url: str, allowed: bool) -> tuple[bool, str]:
    """Executa uma ação vinda de GET /response/agent/{id}/pending. Devolve (sucesso, saída)."""
    if not allowed:
        return False, "resposta desativada neste agente (inicie com --allow-response)"
    try:
        name, params = action["action"], action.get("params") or {}
        if name == "kill_process":
            return True, kill_process(params)
        if name == "isolate_host":
            return True, isolate_host(api_url)
        if name == "unisolate_host":
            return True, unisolate_host()
        return False, f"ação desconhecida: {name}"
    except (ActionError, psutil.Error, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
