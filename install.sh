#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Amnezia Panel (Satanpapa/amnezia-self-panel) — Debian/Ubuntu VPS installer.
# Run as root: bash <(curl -fsSL https://raw.githubusercontent.com/Satanpapa/amnezia-self-panel/main/install.sh)

readonly REPO="https://github.com/Satanpapa/amnezia-self-panel.git"
readonly APP="/opt/amnezia-panel/app"
readonly DATA="/var/lib/amnezia-panel"
readonly ETC="/etc/amnezia-panel"
readonly ENV_FILE="${ETC}/panel.env"
readonly WEB="/var/www/amnezia-panel"
readonly GO_VERSION="1.25.12"
readonly AWG_TOOLS_COMMIT="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
readonly AWG_GO_COMMIT="b5928efb6ca19f0153958460c3d141f04abc5c2e"
readonly WEB_PORT="${PANEL_WB_PORT:-8080}"

