"""HostAudit — Local host security posture check & Security Score (0–100) for Linux & Windows."""

from __future__ import annotations

import os
import platform
import socket
import stat
from pathlib import Path
from typing import Any

from secdeck.modules.net_radar import snapshot_network


def _check_ssh_permissions() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    ssh_dir = Path.home() / ".ssh"
    if not ssh_dir.exists():
        checks.append(
            {
                "id": "ssh_dir",
                "title": "Каталог ~/.ssh",
                "status": "pass",
                "points": 0,
                "detail": "Каталог ~/.ssh отсутствует (приватные ключи не найдены).",
                "fix": "",
            }
        )
        return checks

    is_windows = platform.system().lower().startswith("win")
    if is_windows:
        checks.append(
            {
                "id": "ssh_dir",
                "title": "Каталог .ssh найден (Windows)",
                "status": "info",
                "points": 0,
                "detail": f"Проверьте права NTFS на {ssh_dir} (доступ только для текущего пользователя).",
                "fix": "icacls %USERPROFILE%\\.ssh /inheritance:r /grant:r %USERNAME%:F",
            }
        )
        return checks

    dir_mode = stat.S_IMODE(ssh_dir.stat().st_mode)
    if dir_mode & 0o077:
        checks.append(
            {
                "id": "ssh_dir_mode",
                "title": "Слишком открытые права на ~/.ssh",
                "status": "fail",
                "points": -15,
                "detail": f"Текущие права: {oct(dir_mode)} (рекомендуется 0o700).",
                "fix": "chmod 700 ~/.ssh",
            }
        )
    else:
        checks.append(
            {
                "id": "ssh_dir_mode",
                "title": "Права на ~/.ssh в порядке",
                "status": "pass",
                "points": 0,
                "detail": f"Права {oct(dir_mode)} — доступ только у владельца.",
                "fix": "",
            }
        )

    bad_keys = []
    for p in ssh_dir.iterdir():
        if not p.is_file():
            continue
        if p.name.endswith(".pub") or p.name in ("known_hosts", "known_hosts.old", "config", "authorized_keys"):
            continue
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            bad_keys.append(f"{p.name} ({oct(mode)})")

    if bad_keys:
        checks.append(
            {
                "id": "ssh_key_perms",
                "title": "Приватные SSH-ключи доступны другим пользователям",
                "status": "fail",
                "points": -20,
                "detail": "Проблемные ключи: " + ", ".join(bad_keys),
                "fix": "chmod 600 ~/.ssh/id_*",
            }
        )
    else:
        checks.append(
            {
                "id": "ssh_key_perms",
                "title": "Права приватных SSH-ключей защищены",
                "status": "pass",
                "points": 0,
                "detail": "Приватные ключи с небезопасными правами не обнаружены.",
                "fix": "",
            }
        )
    return checks


def _list_autostart_items() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    system = platform.system().lower()
    if system == "linux":
        for folder, kind in (
            (Path.home() / ".config" / "autostart", "XDG Autostart"),
            (Path.home() / ".config" / "systemd" / "user", "Systemd User Unit"),
        ):
            if folder.exists():
                for p in sorted(folder.iterdir()):
                    if p.is_file() or p.is_symlink():
                        items.append({"name": p.name, "kind": kind, "path": str(p)})
    elif system.startswith("win"):
        startup = Path(os.getenv("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        if startup.exists():
            for p in sorted(startup.iterdir()):
                items.append({"name": p.name, "kind": "Windows Startup", "path": str(p)})
    return items[:40]


def run_host_audit() -> dict[str, Any]:
    """Run defensive local host audit and compute a 0–100 Security Score."""
    score = 100
    checks: list[dict[str, Any]] = []

    # 1) Non-root / privilege check
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        checks.append(
            {
                "id": "non_root",
                "title": "Запуск от root",
                "status": "fail",
                "points": -20,
                "detail": "Обычная работа под root повышает риск при компрометации любого приложения.",
                "fix": "Используйте обычного пользователя и sudo только для разовых админ-задач.",
            }
        )
    else:
        checks.append(
            {
                "id": "non_root",
                "title": "Работа без постоянных прав root",
                "status": "pass",
                "points": 0,
                "detail": "Текущая сессия запущена от обычного пользователя.",
                "fix": "",
            }
        )

    # 2) SSH permissions
    checks.extend(_check_ssh_permissions())

    # 3) Exposed listening ports via NetRadar
    net = snapshot_network()
    exposed = [p for p in net["listening"] if p["exposed_all"]]
    high_exposed = [p for p in exposed if p["risk"] == "high"]

    if high_exposed:
        ports_str = ", ".join(f"{p['port']} ({p['service'] or p['process']})" for p in high_exposed)
        checks.append(
            {
                "id": "exposed_sensitive_ports",
                "title": "Чувствительные сервисы слушают на всех интерфейсах (0.0.0.0)",
                "status": "fail",
                "points": -20,
                "detail": f"Открыты наружу: {ports_str}",
                "fix": "Привяжите локальные БД/сервисы к 127.0.0.1 и закройте порты файрволом (ufw / Windows Firewall).",
            }
        )
    elif len(exposed) > 3:
        checks.append(
            {
                "id": "exposed_ports",
                "title": f"Обнаружено {len(exposed)} портов на 0.0.0.0",
                "status": "warn",
                "points": -8,
                "detail": ", ".join(f"{p['port']}/{p['process']}" for p in exposed[:8]),
                "fix": "Проверьте в NetRadar, действительно ли все эти сервисы должны принимать внешние подключения.",
            }
        )
    else:
        checks.append(
            {
                "id": "exposed_ports",
                "title": "Минимальная поверхность открытых портов",
                "status": "pass",
                "points": 0,
                "detail": f"Открытых наружу портов: {len(exposed)} (критичных БД/RDP не найдено).",
                "fix": "",
            }
        )

    # 4) Dotfiles world-writable check (Linux/macOS)
    if not platform.system().lower().startswith("win"):
        writable_dotfiles = []
        for name in (".bashrc", ".zshrc", ".profile", ".gitconfig"):
            fp = Path.home() / name
            if fp.exists() and (fp.stat().st_mode & stat.S_IWOTH):
                writable_dotfiles.append(name)
        if writable_dotfiles:
            checks.append(
                {
                    "id": "dotfile_perms",
                    "title": "Конфиги оболочки доступны на запись всем",
                    "status": "fail",
                    "points": -15,
                    "detail": ", ".join(writable_dotfiles),
                    "fix": "chmod o-w ~/.bashrc ~/.zshrc ~/.profile ~/.gitconfig",
                }
            )
        else:
            checks.append(
                {
                    "id": "dotfile_perms",
                    "title": "Права на конфиги оболочки безопасны",
                    "status": "pass",
                    "points": 0,
                    "detail": "Файлы .bashrc/.zshrc/.gitconfig защищены от записи посторонними.",
                    "fix": "",
                }
            )

    # 5) Autostart inventory
    autostart = _list_autostart_items()
    if len(autostart) > 15:
        checks.append(
            {
                "id": "autostart_count",
                "title": f"Много элементов автозапуска ({len(autostart)})",
                "status": "warn",
                "points": -5,
                "detail": "Регулярно проверяйте список автозагрузки на лишние или забытые программы.",
                "fix": "Просмотрите таблицу автозапуска ниже и отключите ненужные юниты.",
            }
        )
    else:
        checks.append(
            {
                "id": "autostart_count",
                "title": f"Автозапуск под контролем ({len(autostart)} эл.)",
                "status": "pass",
                "points": 0,
                "detail": "Количество автозапускаемых сервисов пользователя в норме.",
                "fix": "",
            }
        )

    for c in checks:
        score += int(c.get("points", 0))
    score = max(0, min(100, score))

    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 55 else "D"))
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "score": score,
        "grade": grade,
        "checks": checks,
        "autostart": autostart,
    }
