"""Built-in SecDeck example plugin: SHA-256 file integrity hasher."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path


def main() -> None:
    target = Path(os.getenv("SECDECK_INPUT_TARGET", ".")).expanduser().resolve()
    if not target.exists():
        print(f"Путь не найден: {target}")
        return

    files = [target] if target.is_file() else sorted(p for p in target.iterdir() if p.is_file())[:50]
    print(f"=== SHA-256 Integrity Report: {target} ({len(files)} files) ===")
    for f in files:
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        print(f"{digest}  {f.name}")


if __name__ == "__main__":
    main()
