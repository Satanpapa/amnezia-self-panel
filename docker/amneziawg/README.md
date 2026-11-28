# AmneziaWG Docker runtime image

This image is built locally from the official AmneziaWG upstream projects. It is not pulled from an unverified third-party registry.

Pinned upstream sources:
- `amneziawg-go`: commit `b5928efb6ca19f0153958460c3d141f04abc5c2e`
- `amneziawg-tools`: commit `ee0f0a9aa34ff0a0da4b3433b9512781cfe02843` (3.1 release)

Build from the repository root:

```bash
docker build -f docker/amneziawg/Dockerfile -t amnezia-panel/awg:3.1.20260812 .
```

The runtime image contains both standard WireGuard entry points (`wg`, `wg-quick`) and the AmneziaWG tools (`awg`, `awg-quick`), plus the official AmneziaWG userspace fallback. The entrypoint brings up one interface and performs `wg-quick down` / `awg-quick down` when Docker sends a stop signal.

The panel's Docker runtime uses a per-profile bridge-network container, publishes only that profile's UDP listen port, mounts the generated config directory read-only, grants only `NET_ADMIN`, maps `/dev/net/tun` for userspace fallback, drops all other Linux capabilities, uses a read-only root filesystem and sets `no-new-privileges`. It does not use Docker `privileged: true`, host networking, the Docker socket inside the VPN container, or `SYS_MODULE`.

Docker still controls a high-privilege host daemon. Only administrators who trust the panel and Docker daemon should enable `DOCKER_RUNTIME_ALLOW_MUTATIONS=true`.
