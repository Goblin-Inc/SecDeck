#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON="$ROOT_DIR/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
  python3 -m venv --system-site-packages "$ROOT_DIR/.venv"
  "$ROOT_DIR/.venv/bin/pip" install -r requirements.txt
fi

exec "$PYTHON" -m secdeck.desktop "$@"
