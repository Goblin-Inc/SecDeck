"""NetRadar — Live local network connections & listening ports monitor (Linux & Windows)."""

from __future__ import annotations

import socket
from collections import defaultdict
from typing import Any

import psutil

# Ports that deserve a quick visual highlight when exposed on 0.0.0.0 / ::
SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


def _addr_str(addr: Any) -> tuple[str, int]:
    if not addr:
        return "", 0
    return str(addr.ip), int(addr.port)


def snapshot_network() -> dict[str, Any]:
    """Capture active TCP/UDP connections, listening ports, and process graph nodes."""
    connections: list[dict[str, Any]] = []
    listening: list[dict[str, Any]] = []
    proc_map: dict[int, dict[str, Any]] = {}
    remote_hosts: dict[str, int] = defaultdict(int)
    warnings: list[str] = []

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        raw_conns = []
        warnings.append("Часть системных соединений скрыта (нет прав root/admin) — показаны доступные процессы.")

    for c in raw_conns:
        pid = c.pid or 0
        proc_name = "system"
        if pid > 0:
            if pid not in proc_map:
                try:
                    p = psutil.Process(pid)
                    proc_map[pid] = {
                        "pid": pid,
                        "name": p.name(),
                        "username": p.username() if hasattr(p, "username") else "",
                        "connections": 0,
                        "listening": 0,
                    }
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_map[pid] = {"pid": pid, "name": f"pid:{pid}", "username": "", "connections": 0, "listening": 0}
            proc_name = proc_map[pid]["name"]

        lip, lport = _addr_str(c.laddr)
        rip, rport = _addr_str(c.raddr)
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        status = c.status or "NONE"

        if status == "LISTEN":
            exposed = lip in ("0.0.0.0", "::", "*")
            risk = "high" if (exposed and lport in SENSITIVE_PORTS) else ("medium" if exposed else "low")
            listening.append(
                {
                    "pid": pid,
                    "process": proc_name,
                    "proto": proto,
                    "ip": lip,
                    "port": lport,
                    "service": SENSITIVE_PORTS.get(lport, ""),
                    "exposed_all": exposed,
                    "risk": risk,
                }
            )
            if pid in proc_map:
                proc_map[pid]["listening"] += 1
        elif rip:
            is_local = rip.startswith("127.") or rip == "::1"
            connections.append(
                {
                    "pid": pid,
                    "process": proc_name,
                    "proto": proto,
                    "local": f"{lip}:{lport}",
                    "remote_ip": rip,
                    "remote_port": rport,
                    "status": status,
                    "is_local": is_local,
                }
            )
            if pid in proc_map:
                proc_map[pid]["connections"] += 1
            if not is_local:
                remote_hosts[rip] += 1

    # Build lightweight graph data for live Canvas visualization
    nodes = [{"id": "host", "label": socket.gethostname(), "kind": "host"}]
    edges = []
    seen_procs: set[str] = set()
    seen_remotes: set[str] = set()

    for item in connections[:60]:
        p_id = f"proc:{item['pid']}:{item['process']}"
        if p_id not in seen_procs:
            seen_procs.add(p_id)
            nodes.append({"id": p_id, "label": f"{item['process']} ({item['pid']})", "kind": "process"})
            edges.append({"from": "host", "to": p_id, "kind": "local"})
        if not item["is_local"]:
            r_id = f"rem:{item['remote_ip']}"
            if r_id not in seen_remotes:
                seen_remotes.add(r_id)
                nodes.append({"id": r_id, "label": item["remote_ip"], "kind": "remote"})
            edges.append({"from": p_id, "to": r_id, "kind": "external", "port": item["remote_port"]})

    return {
        "hostname": socket.gethostname(),
        "summary": {
            "active_connections": len(connections),
            "listening_ports": len(listening),
            "exposed_ports": sum(1 for x in listening if x["exposed_all"]),
            "unique_remote_ips": len(remote_hosts),
        },
        "warnings": warnings,
        "listening": sorted(listening, key=lambda x: (x["risk"] != "high", not x["exposed_all"], x["port"])),
        "connections": connections[:120],
        "graph": {"nodes": nodes[:45], "edges": edges[:80]},
    }


def terminate_process_safe(pid: int) -> dict[str, Any]:
    """Terminate a user-owned process by PID (refuses critical PID <= 1)."""
    if pid <= 1:
        raise ValueError("Нельзя завершить системный процесс с PID <= 1")
    proc = psutil.Process(pid)
    name = proc.name()
    proc.terminate()
    return {"terminated": True, "pid": pid, "name": name}
