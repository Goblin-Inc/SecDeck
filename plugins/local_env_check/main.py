"""Built-in SecDeck example plugin: checks local user home directory hygiene."""

from __future__ import annotations

import os
import stat
from pathlib import Path


def main() -> None:
    home = Path.home()
    print(f"=== Local Hygiene Check ({home}) ===")
    for name in (".bashrc", ".zshrc", ".gitconfig"):
        p = home / name
        if p.exists():
            mode = oct(stat.S_IMODE(p.stat().st_mode))
            world_writable = bool(p.stat().st_mode & stat.S_IWOTH)
            flag = "WARN: world-writable!" if world_writable else "OK"
            print(f"{name:14} mode={mode}  [{flag}]")
    print("Проверка завершена.")


if __name__ == "__main__":
    main()
