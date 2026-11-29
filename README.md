# Amnezia Panel

## One-command VPS installation

Supported target: Debian/Ubuntu with systemd, x86_64 or aarch64, at least 5 GB free disk space. The installer builds the Rust backend and React frontend, runs Rust checks/tests, installs pinned AmneziaWG tools and userspace backend, creates systemd services, and verifies the API, web UI and Nginx API proxy.

Run as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Satanpapa/amnezia-self-panel/main/install.sh)
```

The panel is deliberately bound to loopback only. After installation, create an SSH tunnel from your PC:

```bash
ssh -L 8080:127.0.0.1:8080 root@YOUR_VPS_IP
```

Then open `http://127.0.0.1:8080` in your browser. To use another local port, set `PANEL_WEB_PORT=8081` before running the installer and use that port in the SSH command.

**Live VPN changes are disabled by default.** The backend service runs as root so the Linux Host runtime can manage interfaces after an explicit opt-in. For a fresh installation only, set `ENABLE_HOST_MUTATIONS=true` before running the installer to enable start/stop and live peer changes. Review the security notes below first. On an existing installation the installer preserves `/etc/amnezia-panel/panel.env`, including its runtime flags, database and master key.

The first administrator password must be 12–256 characters. Back up `WIREGUARD_MASTER_KEY` from `/etc/amnezia-panel/panel.env` securely: losing it makes encrypted VPN private keys unrecoverable. The installer does not configure a public HTTP/HTTPS listener; keep the panel behind the SSH tunnel unless you separately design and harden a TLS/access-control deployment.

A successful API/UI health check confirms the panel services, not a working Internet VPN. After creating a profile and client, test native-client import, handshake and traffic from a separate device. The current client config is split-tunnel; full-tunnel NAT/forwarding, IPv6 routing and DNS leak tests are still outstanding. OpenVPN/Cloak records remain metadata-only.

Self-hosted control plane with working Linux Host and Docker runtimes for WireGuard / AmneziaWG. OpenVPN and Cloak records are currently metadata-only; they do not have a live runtime or client configuration exporter.

**Current stack**
- Backend: Rust, Tokio, Axum, SQLx, SQLite, Argon2id.
- Frontend: React, TypeScript, Vite.
- Deployment target: Linux VPS. Opt-in Linux Host and per-profile Docker runtimes support WireGuard / AmneziaWG lifecycle, live peer changes, live statistics and automatic access/traffic policies. Docker requires a locally built image and explicit Docker mutation opt-in.

## Current progress

- [x] Rust API bootstrap and SQLite migrations.
- [x] Health endpoint and authenticated runtime-status endpoint.
- [x] First-run administrator setup (one administrator, one-time setup).
- [x] Argon2id password hashing.
- [x] Opaque random session token in HttpOnly cookie; only its SHA-256 hash is stored.
- [x] Login, session check and logout endpoints.
- [x] React setup/login screens connected to the API.
- [x] GitHub Actions: Rust `cargo check` + `cargo test`, frontend production build.
- [x] Preview data model for protocol containers and clients.
- [x] Database-level trigger guards against duplicate client IP allocation during concurrent creates.
- [x] Container/client CRUD, IPv4 allocation, one-time Bearer token issuance/rotation and client config export in the enabled Host/Docker WG/AWG runtimes.
- [x] Reject overlapping IPv4 address pools for newly created VPN records.
- [x] Enforce transport compatibility in API and UI: WireGuard / AmneziaWG use UDP; OpenVPN over Cloak uses TCP.
- [x] Generate Curve25519 keypairs for WireGuard-compatible server profiles and clients; encrypt both private keys at rest with ChaCha20-Poly1305.
- [x] Generate a unique 32-byte WireGuard/AmneziaWG peer preshared key for new clients; encrypt it at rest with a distinct authenticated `PSK1` envelope and include it in both server and client configs. Legacy peers without a stored PSK remain compatible.
- [x] Provision server identity once through an authenticated endpoint; prevent accidental replacement and increment profile revision.
- [x] Generate a 32-byte AWG 3.1 HeaderProtectionKey once, encrypt it with a separate `HPK1` envelope and never serialize the secret.
- [x] Require AWG 3.1 plus S1-S4 >= 12 to provision HeaderProtectionKey; preserve this invariant when editing an already-provisioned profile.
- [x] Store only the public key in normal client API responses; private key ciphertext is never serialized.
- [x] Authenticated, audited, no-store server/client `.conf` draft downloads with keypair consistency checks and disabled/expired client restrictions.
- [x] Persist validated AmneziaWG 1.5 / 2.0 / 3.1 profile settings (Jc/Jmin/Jmax, S1-S4, H1-H4, I1-I5 and AWG 3.1 transport flags) as metadata.
- [x] Validate AWG junk packet ranges, padding constraints, header range overlaps and version-gated S3/S4 fields.
- [x] Guard current upstream AmneziaWG 3.1 tool limits: ContentPaddingAddition 0–65535 and combined I1-I5 strings <=3000 characters.
- [x] Edit saved AWG profiles through a revision-checked API; every accepted edit increments the profile revision and creates an audit event.
- [x] Protocol Studio UI with AWG profile editor, server overview, searchable/filterable client list and responsive navigation.
- [x] Unit tests for subnet overlap and adjacency.
- [x] RuntimeAdapter boundary, safe PreviewRuntime, Linux Host runtime and Bollard-based Docker lifecycle.
- [x] Linux host prerequisite checks for root, `CAP_NET_ADMIN`, TUN/kernel modules and root-owned `ip`, `wg`, `awg`, `wg-quick`, `awg-quick` / userspace daemons.
- [x] Opt-in Linux host interface start/stop through fixed `wg-quick` / `awg-quick` argv (no shell), protected `0700` config directory and `0600` files.
- [x] Authenticated server start/stop API and dashboard controls, with a separate DB runtime-operation lock and audit events.
- [x] Startup recovery marks interrupted start/stop operations as requiring cleanup; host stop is idempotent when the interface/config have already disappeared.
- [x] Read-only live peer stats from `wg/awg show <interface> dump` in Host mode and bounded Docker exec in Docker mode; only public keys/IPs/handshake/RX/TX are exposed, while endpoint and preshared-key columns are discarded.
- [x] Clients UI shows live RX/TX and latest handshake, automatically refreshed every 15 seconds for running Host or Docker profiles.
- [x] Overview aggregates live peer RX/TX counters across running Host and Docker profiles.
- [x] Client creation while stopped is persisted for the next start; live WireGuard / AmneziaWG peer addition and revocation are serialized with the shared per-profile runtime-operation lock.
- [x] Authenticated one-time `POST /api/containers/:id/awg-header-protection-key` endpoint and dashboard status/button.
- [x] Docker container create/start/stop/remove lifecycle through Bollard, with a pinned official AmneziaWG image, isolated bridge-network container, per-profile UDP port, read-only config bind mount, NET_ADMIN only, optional TUN device mapping, read-only rootfs and no-new-privileges.
- [x] Initial server interface start/stop and initial active-peer installation from generated configuration.
- [x] Live peer revocation for running Host and Docker WireGuard / AmneziaWG profiles; the API removes the peer through the selected runtime before committing the disabled state.
- [x] Live peer addition to running Host and Docker WireGuard / AmneziaWG profiles through fixed-argument control commands; Docker sends PSKs only over exec stdin and creates a short-lived mode-0600 file on the container's private `/run` tmpfs.
- [x] Background expiration cleanup every 30 seconds in explicitly enabled Host or Docker mode; it verifies the interface/container, removes expired peers, updates client state and records a system audit event.
- [x] Cumulative per-client RX+TX traffic accounting with persisted counter snapshots and counter-reset handling.
- [x] Automatic traffic-quota enforcement in the 30-second Host / Docker policy worker; zero means unlimited and reached quotas remove the live peer.
- [ ] Profile-wide hot reload for AWG settings without stop/start.
- [ ] True recurring subscription URLs with automatic client refresh; current Bearer endpoints return a config only when explicitly requested.
- [ ] End-to-end import fixtures for .conf, vpn:// and QR in the official Amnezia clients.
- [ ] Full-tunnel Internet gateway: IP forwarding, NAT/firewall policy, IPv6 routing and DNS leak tests.
- [ ] Real OpenVPN and OpenVPN-over-Cloak runtimes, credentials and config exports; current records are metadata-only.
- [ ] Encrypted backups and safe Docker image updates with rollback.
- [ ] Installer/CLI, Docker Compose deployment and automated TLS/ACME setup.
- [ ] Reproducible dependency lockfiles (Cargo.lock and package-lock.json) and locked CI installs.
- [ ] CSRF token strategy, multi-admin/roles, password reset and end-to-end security tests.

## Run locally

Requirements: Rust stable toolchain, Node.js 22+, npm.

### Backend

```bash
cd backend
cp .env.example .env
cargo run
```

The API binds to 127.0.0.1:4000 by default and creates data/amnezia-panel.db. RUNTIME_MODE=preview is the safe default. Set RUNTIME_MODE=host for the Linux host runtime; it requires effective UID 0, CAP_NET_ADMIN, ip, wg/awg, wg-quick/awg-quick, and the appropriate kernel module or userspace TUN implementation. Host mutations remain disabled unless HOST_RUNTIME_ALLOW_MUTATIONS=true is explicitly set. The host runtime uses fixed binaries and argv without a shell, with sanitized child environments and root-owned, non-writable executable paths. For Docker mode, first build the image from the repository root with: docker build -f docker/amneziawg/Dockerfile -t amnezia-panel/awg:3.1.20260812 . Then set RUNTIME_MODE=docker, DOCKER_RUNTIME_ALLOW_MUTATIONS=true and (optionally) DOCKER_AWG_IMAGE to that local image tag. Docker mutations are OFF by default. The Docker daemon/socket is effectively root-equivalent; only enable it on a trusted Linux host and keep the panel API private. The backend writes the same protected server config directory on the Docker host and bind-mounts each profile config read-only into its container. Therefore, when the backend itself runs in a container, the configured path must resolve to the same host path from the Docker daemon's perspective. The Docker VPN container receives only NET_ADMIN, drops all other capabilities, has a read-only root filesystem, no-new-privileges and a single published UDP port. Its config is mounted at `/etc/amnezia-panel/<interface-name>.conf`, so wg-quick/awg-quick create the interface name expected by subsequent live commands. It does not use privileged mode, host networking or SYS_MODULE. The AWG kernel module or /dev/net/tun must be available on the Docker host; TUN is passed into the VPN container only when the device exists. Both real runtimes write the server private key in plaintext to the protected host config directory (0700 directory, 0600 file) while an interface/container is active. Stop the managed profile to remove the generated config. Run the panel only on a trusted host and keep its admin UI private.

### Frontend

In another terminal:

```bash
cd web
npm install
npm run dev
```

Open the Vite URL (normally http://127.0.0.1:5173). The dev server proxies `/api` requests to the Rust API.

## API

- `GET /api/health`
- `GET /api/setup/status`
- `POST /api/setup/initialize`
- `POST /api/auth/login`
- `GET /api/auth/me`
- `POST /api/auth/logout`
- `GET /api/runtime/status` (authenticated; reports Docker/preview state and whether `WIREGUARD_MASTER_KEY` is configured)
- `GET /api/containers` / `POST /api/containers`
- `PUT /api/containers/:container_id/awg-profile` (authenticated, revision-checked metadata update)
- `POST /api/containers/:container_id/wireguard-server-key` (one-time encrypted server-key provisioning)
- `POST /api/containers/:container_id/awg-header-protection-key` (one-time encrypted AWG 3.1 header-protection key provisioning; requires S1-S4 >= 12)
- `POST /api/containers/:container_id/clients`
- `POST /api/containers/:container_id/start` (Host or Docker runtime; builds config and starts the WG/AWG interface/container)
- `POST /api/containers/:container_id/stop` (Host or Docker runtime; stops the managed WG/AWG interface/container)
- `GET /api/containers/:container_id/peer-stats` (authenticated, read-only; live peer handshake and RX/TX counters)
- `GET /api/containers/:container_id/server-config` (authenticated server `.conf` draft; includes active, unexpired peers)
- `GET /api/clients/:client_id/config` (authenticated `.conf` draft; denied for disabled or expired clients)
- `GET /api/clients/:client_id/vpn-uri` (authenticated Amnezia `vpn://` export of the same native WG/AWG `.conf`; available only for enabled, unexpired clients)
- `GET /api/clients/:client_id/vpn-uri/qr.svg` (admin-authenticated SVG QR code of the same `vpn://` export; no-store)
- `GET /api/subscriptions/vpn-uri/qr.svg` (Bearer-token SVG QR export; token only in Authorization header; no-store)
- `GET /api/subscriptions/vpn-uri` (Bearer-token Amnezia `vpn://` export; send the one-time token in `Authorization: Bearer <token>`, never in the URL)
- `GET /api/subscriptions/config` (client `.conf` export; send the one-time token as `Authorization: Bearer <token>`; token is never accepted in URL/query and the export is audited without recording the token)
- `POST /api/clients/:client_id/subscription-token` (rotate an enabled client bearer token; immediately invalidates the previous token and returns the replacement once)
- `POST /api/clients/:client_id/preshared-key` (provision an encrypted per-peer PSK for a legacy WireGuard / AmneziaWG client while its VPN profile is stopped; applies on the next start)
- `POST /api/clients/:client_id/preshared-key/rotate` (replace an existing encrypted per-peer PSK while the VPN profile is stopped; invalidates old client configs and requires re-export/reimport)

AmneziaWG profiles are submitted with `awg_settings` when creating an `amnezia-awg` record. Settings are persisted as JSON metadata and validated server-side (including AWG 3.1 ContentPaddingAddition, RandomTrailers and DisableCookies). Existing AWG profiles can be edited while stopped; updates require the current `expected_revision`, increment `revision`, and are audited. AWG settings are rendered into the next server/client `.conf` and are applied when the interface is started. The active interface is not hot-reloaded; backend and UI reject profile edits while it is running. The current model stores one shared AWG parameter set rather than independent server/client overrides. HeaderProtectionKey is provisioned once as a cryptographically random 32-byte secret and encrypted at rest with a separate `HPK1` authenticated-encryption envelope. The API returns only an `awg_header_protection_key_configured` boolean; the secret is never included in normal API responses or audit records. Provisioning requires AWG 3.1 and S1-S4 >= 12. Once provisioned, profile edits cannot lower any of those padding values or switch away from AWG 3.1.
- `GET /api/clients`
- `POST /api/clients/:client_id/disable`

For AmneziaWG/WireGuard key provisioning, configure `WIREGUARD_MASTER_KEY` in the backend `.env` as 64 hex characters (32 random bytes). Generate it once with `openssl rand -hex 32`. The backend keeps its copied environment value, decoded bytes, and resident master key in zeroizing wrappers. Back it up securely outside the database: losing it makes encrypted private keys unrecoverable. Do not rotate it without a migration/rewrapping procedure.

**Master-key rotation:** back up the SQLite database and the old key first. Set `WIREGUARD_MASTER_KEY_OLD` to the currently active 64-hex-character key and `WIREGUARD_MASTER_KEY` to a newly generated 64-hex-character key, then start the backend once. Startup verifies the old key against the database fingerprint and atomically re-encrypts server private keys, client private keys, per-client PSKs and AWG HeaderProtectionKeys before updating the fingerprint. If any ciphertext cannot be authenticated, the transaction rolls back and startup fails; the panel does not silently adopt a key that cannot decrypt existing secrets. On installations upgraded from an older version without a fingerprint, the proposed key must first successfully decrypt every existing secret. After a successful startup, remove `WIREGUARD_MASTER_KEY_OLD` from the environment. The database stores only a SHA-256 fingerprint, never either raw key.

The initial admin password must be 12-256 characters. Usernames are 3-32 ASCII letters, digits, underscore or hyphen.

## Security notes

- The API binds to loopback by default. Keep it behind a trusted reverse proxy. The backend does not enable cross-origin browser access by default; Vite proxies /api during local development, and production should serve the UI and API on the same origin through the reverse proxy. The local `.env` file is required to be owned by the panel runtime user and is restricted to mode 0600; symlink-based `.env` paths are rejected. On Unix, a dedicated SQLite data directory is restricted to 0700 and the database file to 0600; the process uses umask 077 so SQLite journal/WAL/SHM and other new files are not group/world-readable. The process CWD and filesystem root are never chmod-ed automatically. Database paths that resolve through symlinks, shared-writable directories or non-regular files are rejected.
- Set `COOKIE_SECURE=true` when serving over HTTPS.
- Use HTTPS in production; do not expose the development server directly to the Internet.
- Login attempts are rate-limited per normalized username: eight failed attempts in a five-minute window trigger a 60-second cooldown. Only a SHA-256-derived username key and counters are stored; stale throttle rows are periodically cleaned during failed login handling. Full CSRF defenses, password reset and multi-user roles are not implemented yet.
Preview remains the safe default. In explicitly enabled Host or Docker mode, authenticated start/stop creates or removes a real WireGuard/AmneziaWG interface or one isolated per-profile container. Both runtimes support live peer add/revoke, live RX/TX statistics and the 30-second expiry/traffic-quota policy worker. Peer changes and policy enforcement share a per-profile operation lock with start/stop. Docker executes fixed commands through Bollard; one-use PSKs are sent over exec stdin and written only to a private `/run` tmpfs file in the VPN container. Host temporary PSKs are written under `/run/amnezia-panel/secrets` (0700 directory, 0600 file) and removed after use. Traffic usage is cumulative across service restarts; a detected counter reset starts a new counter segment instead of underflowing. Quota enforcement can overshoot by up to one polling interval plus command latency. Client creation for non-WG/AWG metadata protocols is not live-applied. Client `.conf` remains a split-tunnel draft: it does not configure Internet NAT/forwarding, firewall policy or IPv6 routing, and native-client import still needs end-to-end validation.
- Curve25519 keypair generation and authenticated encryption at rest are implemented. Per-client WireGuard preshared keys are generated for new peers, encrypted with their own `PSK1` authenticated envelope, and only decrypted in authorized config/runtime paths; older records with no PSK continue to render without the optional `PresharedKey` directive. AWG 3.1 HeaderProtectionKey is stored separately and encrypted at rest. The authenticated decryption primitive and authorized client `.conf` export endpoint are implemented with zeroizing plaintext buffers. Live peer installation and revocation are implemented in both Host and Docker modes; Docker uses the Bollard exec API, fixed argv, bounded zeroized output and a one-use PSK written only through stdin to a mode-0600 file on the container's private `/run` tmpfs. The initial enabled peers are installed as part of interface startup. The authenticated peer-stats endpoint reads the fixed `wg/awg show <interface> dump` format with a 1 MiB bounded, zeroized output buffer and discards peer endpoint and preshared-key columns before constructing its no-store response. The clients table polls this endpoint every 15 seconds while Host or Docker profiles are running and displays cumulative usage against each client's configured quota. In Host mode, temporary peer PSK files are placed under `/run/amnezia-panel/secrets` on tmpfs with a 0700 directory and 0600 files, then removed after the command. A 30-second policy worker in explicitly enabled Host or Docker mode checks expiry and RX+TX quotas, removes affected peers through the selected runtime, persists counter snapshots and audits automatic revocation. Startup recovery clears stale operation locks and checks each persisted running WG/AWG profile against its selected runtime: the Linux link in Host mode or the labelled managed container in Docker mode. Missing interfaces/containers are marked for cleanup; probe errors leave the database state unchanged. Native Amnezia `vpn://` client export is implemented using the official qCompress-compatible envelope (4-byte big-endian length + zlib level 8 + unpadded Base64URL) around the same generated WireGuard/AmneziaWG `.conf`; the Amnezia client import path recognizes this native config form. QR images encode this exact URI, are generated on demand, and carry `no-store` headers; profile secrets are never persisted in the QR cache or audit log. Profile-wide AWG settings changes still require a full interface stop/start. Client `.conf` uses split-tunnel routing for the VPN profile's IPv4 subnet only. Full-tunnel Internet routing, IPv6, firewall policy, forwarding and NAT must be implemented before this can act as a full Internet VPN.

## Runtime architecture

The HTTP layer depends on a RuntimeAdapter trait rather than directly invoking Docker or shell commands. PreviewRuntime reports metadata-only mode. HostRuntime manages the official wg-quick / awg-quick tools and checks kernel/userspace prerequisites. It can mutate interfaces only when HOST_RUNTIME_ALLOW_MUTATIONS=true is set and effective root plus CAP_NET_ADMIN are present.

DockerRuntime uses Bollard to inspect the local Docker daemon and create one labelled bridge-network container per profile. It publishes the configured UDP listen port, mounts the generated config read-only, adds NET_ADMIN, drops all other capabilities, sets memory/PID limits, uses a read-only root filesystem and no-new-privileges, and maps /dev/net/tun only when it exists. Container stop sends SIGTERM so the entrypoint can run awg-quick down before removal. Docker mutations require DOCKER_RUNTIME_ALLOW_MUTATIONS=true and a locally built image selected by DOCKER_AWG_IMAGE. Docker socket access is root-equivalent: do not expose the API publicly or mount the socket into an untrusted container.

## Project docs

- [Russian development plan](./ПЛАН-РАЗРАБОТКИ.md)
- [Backend architecture decisions](./docs/TECH-STACK.md)
