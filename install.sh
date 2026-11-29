#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Amnezia Panel: Debian/Ubuntu VPS installer.
# Usage: bash <(curl -fsSL https://raw.githubusercontent.com/Satanpapa/amnezia-self-panel/main/install.sh)

readonly REPO="https://github.com/Satanpapa/amnezia-self-panel.git"
readonly APP="/opt/amnezia-panel/app"
readonly DATA="/var/lib/amnezia-panel"
readonly ETC="/etc/amnezia-panel"
readonly ENV_FILE="${ETC}/panel.env"
readonly WEB="/var/www/amnezia-panel"
readonly WEB_PORT="${PANEL_WEB_PORT:-8080}"
readonly GO_VERSION="1.25.12"
readonly AWG_TOOLS_COMMIT="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
readonly AWG_GO_COMMIT="b5928efb6ca19f0153958460c3d141f04abc5c2e"

info() { printf '\033[1;36m[INFO]\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }
trap 'code=$?; echo "Installer failed at line ${LINENO} (exit ${code}). Check: journalctl -u amnezia-panel -n 100 --no-pager" >&2; exit "$code"' ERR

[[ $EUID -eq 0 ]] || die "Run as root."
[[ -r /etc/os-release ]] || die "Cannot identify Linux distribution."
. /etc/os-release
[[ "${ID:-}" == debian || "${ID:-}" == ubuntu ]] || die "Debian/Ubuntu only; detected ${PRETTY_NAME:-unknown}."
[[ "$(uname -m)" == x86_64 || "$(uname -m)" == aarch64 ]] || die "Only x86_64 and aarch64 are supported."
command -v systemctl >/dev/null || die "systemd is required."
free_gb=$(df -Pm /opt | awk 'NR==2 {print int($4/1024)}')
ram_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( free_gb >= 5 )) || die "Need at least 5 GB free disk space; found ${free_gb} GB."
(( ram_mb >= 1500 )) || warn "Only ${ram_mb} MB RAM. Build may need swap; 2 GB+ is recommended."
ok "Preflight: ${PRETTY_NAME:-$ID}, $(uname -m), ${free_gb} GB free, ${ram_mb} MB RAM."

export DEBIAN_FRONTEND=noninteractive
info "Installing OS dependencies..."
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git openssl build-essential pkg-config libssl-dev libsqlite3-dev clang make iproute2 iptables wireguard-tools openresolv kmod nodejs npm python3 nginx
apt-get install -y wireguard-go || warn "wireguard-go package unavailable; WireGuard will require its kernel module."
if ss -H -ltn "sport = :${WEB_PORT}" | grep -q .; then
  die "Local web port ${WEB_PORT} is already in use. Set PANEL_WEB_PORT to another free port."
fi

node_major=$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || echo 0)
if (( node_major < 22 )); then
  info "Installing Node.js 22..."
  curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/amnezia-nodesource.sh
  bash /tmp/amnezia-nodesource.sh
  apt-get install -y nodejs
  rm -f /tmp/amnezia-nodesource.sh
fi
node_major=$(node -p 'Number(process.versions.node.split(".")[0])')
(( node_major >= 22 )) || die "Node.js 22+ required; found $(node --version)."

if ! command -v rustup >/dev/null 2>&1; then
  info "Installing Rust stable..."
  curl -fsSL https://sh.rustup.rs -o /tmp/amnezia-rustup.sh
  sh /tmp/amnezia-rustup.sh -y --profile minimal --default-toolchain stable
  rm -f /tmp/amnezia-rustup.sh
fi
[[ -r /root/.cargo/env ]] && . /root/.cargo/env
rustup toolchain install stable --profile minimal
rustup default stable
rust_version=$(rustc --version | awk '{print $2}')
[[ "$(printf '%s\n' 1.85.0 "$rust_version" | sort -V | head -n1)" == 1.85.0 ]] || die "Rust 1.85+ required; found ${rust_version}."

case "$(uname -m)" in x86_64) go_arch=amd64 ;; aarch64) go_arch=arm64 ;; esac
go_root="/opt/go-${GO_VERSION}"
if [[ ! -x "${go_root}/bin/go" ]]; then
  info "Installing Go ${GO_VERSION} for the AmneziaWG userspace backend..."
  tmp=$(mktemp -d)
  curl -fL --retry 3 "https://go.dev/dl/go${GO_VERSION}.linux-${go_arch}.tar.gz" -o "${tmp}/go.tar.gz"
  tar -xzf "${tmp}/go.tar.gz" -C "$tmp"
  mv "${tmp}/go" "$go_root"
  rm -rf "$tmp"
fi
export PATH="${go_root}/bin:/root/.cargo/bin:${PATH}"
go version | grep -F "go${GO_VERSION}" >/dev/null || die "Go ${GO_VERSION} is not available."
ok "Toolchains: $(rustc --version); $(node --version); $(go version)."

info "Building pinned AmneziaWG tools..."
tmp=$(mktemp -d)
git init -q "${tmp}/tools"
git -C "${tmp}/tools" remote add origin https://github.com/amnezia-vpn/amneziawg-tools.git
git -C "${tmp}/tools" fetch --depth 1 origin "$AWG_TOOLS_COMMIT"
git -C "${tmp}/tools" checkout -q FETCH_HEAD
make -C "${tmp}/tools/src" -j"$(nproc)"
install -o root -g root -m 0755 "${tmp}/tools/src/wg" /usr/local/bin/awg
install -o root -g root -m 0755 "${tmp}/tools/src/wg-quick/linux.bash" /usr/local/bin/awg-quick
rm -rf "$tmp"

info "Building pinned AmneziaWG userspace backend..."
tmp=$(mktemp -d)
git init -q "${tmp}/awg-go"
git -C "${tmp}/awg-go" remote add origin https://github.com/amnezia-vpn/amneziawg-go.git
git -C "${tmp}/awg-go" fetch --depth 1 origin "$AWG_GO_COMMIT"
git -C "${tmp}/awg-go" checkout -q FETCH_HEAD
(cd "${tmp}/awg-go" && go mod download && go mod verify && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "${tmp}/amneziawg-go" .)
install -o root -g root -m 0755 "${tmp}/amneziawg-go" /usr/local/bin/amneziawg-go
rm -rf "$tmp"
command -v modprobe >/dev/null 2>&1 && modprobe tun >/dev/null 2>&1 || true
[[ -c /dev/net/tun ]] && ok "/dev/net/tun is available." || warn "/dev/net/tun is missing; the VPS provider must enable TUN or load the tun module."

mkdir -p /opt/amnezia-panel
if [[ -d "${APP}/.git" ]]; then
  info "Updating existing checkout (fast-forward only)..."
  git -C "$APP" fetch --depth 1 origin main
  git -C "$APP" checkout main
  git -C "$APP" pull --ff-only origin main
elif [[ -e "$APP" ]]; then
  die "${APP} exists but is not a Git checkout; move it aside first. Nothing was deleted."
else
  info "Cloning ${REPO}..."
  git clone --depth 1 --branch main "$REPO" "$APP"
fi
[[ -f "${APP}/backend/Cargo.toml" && -f "${APP}/web/package.json" ]] || die "Project structure is incomplete."

ram_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
jobs=$(nproc); (( ram_mb < 4096 && jobs > 2 )) && jobs=2; (( ram_mb < 2500 )) && jobs=1
export CARGO_BUILD_JOBS="$jobs"
info "Running Rust formatting, check, tests and release build (jobs=${jobs})..."
(cd "${APP}/backend" && cargo fmt --all && cargo check && cargo test && cargo build --release)

info "Building React frontend..."
(cd "${APP}/web" && npm install --no-audit --no-fund && npm run build)
[[ -s "${APP}/web/dist/index.html" ]] || die "Frontend build did not create dist/index.html."
install -d -o root -g root -m 0755 "$WEB"
find "$WEB" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
cp -a "${APP}/web/dist/." "$WEB/"
chown -R root:root "$WEB"
find "$WEB" -type d -exec chmod 0755 {} +
find "$WEB" -type f -exec chmod 0644 {} +

install -d -o root -g root -m 0700 "$DATA" "$ETC" "${ETC}/interfaces"
if [[ ! -f "$ENV_FILE" ]]; then
  allow_mutations=false
  [[ "${ENABLE_HOST_MUTATIONS:-false}" =~ ^([Tt][Rr][Uu][Ee]|1|[Yy])$ ]] && allow_mutations=true
  master_key=$(openssl rand -hex 32)
  cat > "$ENV_FILE" <<EOF
HOST=127.0.0.1
PORT=4000
DATABASE_URL=sqlite://${DATA}/amnezia-panel.db
COOKIE_SECURE=false
RUNTIME_MODE=host
HOST_RUNTIME_ALLOW_MUTATIONS=${allow_mutations}
HOST_RUNTIME_CONFIG_DIR=${ETC}/interfaces
RUST_LOG=info
WIREGUARD_MASTER_KEY=${master_key}
WIREGUARD_MASTER_KEY_OLD=
DOCKER_RUNTIME_ALLOW_MUTATIONS=false
DOCKER_AWG_IMAGE=amnezia-panel/awg:3.1.20260812
EOF
  chown root:root "$ENV_FILE"; chmod 0600 "$ENV_FILE"
else
  chown root:root "$ENV_FILE"; chmod 0600 "$ENV_FILE"
  warn "Preserving existing panel.env and encryption key."
fi

cat > /etc/systemd/system/amnezia-panel.service <<EOF
[Unit]
Description=Amnezia Panel Rust API
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${APP}/backend
EnvironmentFile=${ENV_FILE}
ExecStart=${APP}/backend/target/release/amnezia-panel
Restart=on-failure
RestartSec=3
UMask=0077
PrivateTmp=true
ProtectHome=true
NoNewPrivileges=true
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/nginx/sites-available/amnezia-panel <<EOF
server {
    listen 127.0.0.1:${WEB_PORT};
    server_name _;
    root ${WEB};
    index index.html;
    add_header X-Content-Type-Options nosniff always;
    location /api/ {
        proxy_pass http://127.0.0.1:4000;
        proxy_http_version 1.1;
        proxy_set_header Host 127.0.0.1:4000;
        proxy_set_header X-Real-IP 127.0.0.1;
        proxy_set_header X-Forwarded-For 127.0.0.1;
        proxy_set_header X-Forwarded-Proto http;
    }
    location / {
        try_files $uri $uri/ /index.html;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/amnezia-panel /etc/nginx/sites-enabled/amnezia-panel
nginx -t

systemctl daemon-reload
systemctl enable amnezia-panel.service nginx
systemctl restart amnezia-panel.service || systemctl start amnezia-panel.service
systemctl restart nginx

info "Checking systemd and HTTP endpoints..."
systemctl is-active --quiet amnezia-panel.service || { journalctl -u amnezia-panel -n 100 --no-pager; die "Rust API service failed."; }
health=""
for i in $(seq 1 30); do
  health=$(curl -fsS --max-time 2 http://127.0.0.1:4000/api/health 2>/dev/null || true)
  [[ -n "$health" ]] && break
  sleep 2
done
[[ -n "$health" ]] || { journalctl -u amnezia-panel -n 100 --no-pager; die "API health check failed."; }
HEALTH_JSON="$health" python3 - <<'PY'
import json, os, sys
value = json.loads(os.environ["HEALTH_JSON"])
if value.get("ok") is not True or value.get("service") != "amnezia-panel-api":
    sys.exit(f"Unexpected health response: {value}")
print("API health: OK —", value)
PY
curl -fsS --max-time 5 "http://127.0.0.1:${WEB_PORT}/" | grep -qi '<html' || die "Web UI HTTP check failed."
curl -fsS --max-time 5 "http://127.0.0.1:${WEB_PORT}/api/health" | grep -q '"ok":true' || die "Nginx API proxy check failed."
ok "Rust API, React UI, Nginx proxy, systemd and build/tests passed."

printf '\nVPN host prerequisites:\n'
for binary in ip wg wg-quick awg awg-quick amneziawg-go; do
  command -v "$binary" >/dev/null 2>&1 && printf '  [OK] %s\n' "$binary" || printf '  [MISSING] %s\n' "$binary"
done
[[ -c /dev/net/tun ]] && printf '  [OK] /dev/net/tun\n' || printf '  [MISSING] /dev/net/tun — ask VPS provider to enable TUN\n'
[[ -x /usr/bin/wireguard-go ]] && printf '  [OK] wireguard-go userspace fallback\n' || printf '  [MISSING] wireguard-go userspace fallback\n'
[[ -d /sys/module/wireguard ]] && printf '  [OK] WireGuard kernel module\n' || printf '  [INFO] WireGuard kernel module not loaded\n'
[[ -d /sys/module/amneziawg ]] && printf '  [OK] AmneziaWG kernel module\n' || printf '  [INFO] AmneziaWG kernel module not loaded; userspace + TUN can be used\n'
cap_hex=$(awk '/CapEff:/ {print $2}' /proc/self/status)
if [[ -n "$cap_hex" ]] && (( (16#$cap_hex & (1 << 12)) != 0 )); then
  printf '  [OK] CAP_NET_ADMIN in installer process\n'
else
  printf '  [MISSING] CAP_NET_ADMIN in installer process\n'
fi
grep -q '^HOST_RUNTIME_ALLOW_MUTATIONS=true

host_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
printf '\n\033[1;32mAmnezia Panel installed.\033[0m\n'
printf 'Open a secure SSH tunnel from your PC:\n  ssh -L %s:127.0.0.1:%s root@%s\n' "$WEB_PORT" "$WEB_PORT" "${host_ip:-VPS_IP}"
printf 'Then open: http://127.0.0.1:%s\n' "$WEB_PORT"
printf '\nFirst launch: create admin password in browser (12–256 characters).\n'
printf 'API logs: journalctl -u amnezia-panel -f\nConfig: %s (root-only; back up WIREGUARD_MASTER_KEY securely)\n' "$ENV_FILE"
printf '\nAPI/UI health does not prove an end-to-end VPN tunnel. Create a profile and client, then test import, handshake and traffic from a separate device.\n'
 "$ENV_FILE" && warn "Live VPN changes are enabled; the backend runs as root." || warn "Live VPN changes remain disabled. Enable only after reviewing host prerequisites."

host_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
printf '\n\033[1;32mAmnezia Panel installed.\033[0m\n'
printf 'Open a secure SSH tunnel from your PC:\n  ssh -L %s:127.0.0.1:%s root@%s\n' "$WEB_PORT" "$WEB_PORT" "${host_ip:-VPS_IP}"
printf 'Then open: http://127.0.0.1:%s\n' "$WEB_PORT"
printf '\nFirst launch: create admin password in browser (12–256 characters).\n'
printf 'API logs: journalctl -u amnezia-panel -f\nConfig: %s (root-only; back up WIREGUARD_MASTER_KEY securely)\n' "$ENV_FILE"
printf '\nAPI/UI health does not prove an end-to-end VPN tunnel. Create a profile and client, then test import, handshake and traffic from a separate device.\n'
 "$ENV_FILE" && warn "Live VPN changes are enabled; the backend runs as root." || warn "Live VPN changes remain disabled. Enable only after reviewing host prerequisites."

host_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
printf '\n\033[1;32mAmnezia Panel installed.\033[0m\n'
printf 'Open a secure SSH tunnel from your PC:\n  ssh -L %s:127.0.0.1:%s root@%s\n' "$WEB_PORT" "$WEB_PORT" "${host_ip:-VPS_IP}"
printf 'Then open: http://127.0.0.1:%s\n' "$WEB_PORT"
printf '\nFirst launch: create admin password in browser (12–256 characters).\n'
printf 'API logs: journalctl -u amnezia-panel -f\nConfig: %s (root-only; back up WIREGUARD_MASTER_KEY securely)\n' "$ENV_FILE"
printf '\nAPI/UI health does not prove an end-to-end VPN tunnel. Create a profile and client, then test import, handshake and traffic from a separate device.\n'
 "$ENV_FILE" && warn "Live VPN changes are enabled; the backend runs as root." || warn "Live VPN changes remain disabled. Enable only after reviewing host prerequisites."

host_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
printf '\n\033[1;32mAmnezia Panel installed.\033[0m\n'
printf 'Open a secure SSH tunnel from your PC:\n  ssh -L %s:127.0.0.1:%s root@%s\n' "$WEB_PORT" "$WEB_PORT" "${host_ip:-VPS_IP}"
printf 'Then open: http://127.0.0.1:%s\n' "$WEB_PORT"
printf '\nFirst launch: create admin password in browser (12–256 characters).\n'
printf 'API logs: journalctl -u amnezia-panel -f\nConfig: %s (root-only; back up WIREGUARD_MASTER_KEY securely)\n' "$ENV_FILE"
printf '\nAPI/UI health does not prove an end-to-end VPN tunnel. Create a profile and client, then test import, handshake and traffic from a separate device.\n'
