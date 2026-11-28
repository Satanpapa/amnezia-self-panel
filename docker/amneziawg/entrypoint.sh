#!/bin/bash
set -Eeuo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "Usage: amnezia-panel-container <wireguard|amnezia-awg> <config-path>" >&2
  exit 64
fi

protocol="$1"
config="$2"

case "$protocol" in
  wireguard) quick="/usr/bin/wg-quick" ;;
  amnezia-awg) quick="/usr/bin/awg-quick" ;;
  *)
    echo "Unsupported VPN protocol: $protocol" >&2
    exit 64
    ;;
esac

if [[ ! -f "$config" ]]; then
  echo "VPN config file is missing" >&2
  exit 66
fi

cleanup() {
  "$quick" down "$config" || true
}
trap cleanup EXIT
trap 'exit 0' INT TERM

"$quick" up "$config"

# Stay alive so Docker owns the interface lifecycle and can deliver stop signals.
while true; do
  sleep 3600 &
  wait "$!"
done
