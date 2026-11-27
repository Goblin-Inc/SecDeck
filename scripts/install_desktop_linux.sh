#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"

ln -sf "$ROOT_DIR/scripts/run_linux.sh" "$HOME/.local/bin/secdeck"

cat > "$HOME/.local/share/applications/secdeck.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SecDeck
GenericName=Cybersecurity & AppSec Hub
Comment=Локальный кибербез-хаб: NetRadar, LeakShield, HostAudit, WebProbe, CryptoDeck, Plugins
Exec=$ROOT_DIR/scripts/run_linux.sh
Icon=$ROOT_DIR/web/icon.svg
Terminal=false
Categories=Development;Security;Network;Utility;
EOF

echo "[SecDeck] Установлено!"
echo "  Команда: secdeck"
echo "  Ярлык:   $HOME/.local/share/applications/secdeck.desktop (Rofi / Fuzzel / KDE)"
