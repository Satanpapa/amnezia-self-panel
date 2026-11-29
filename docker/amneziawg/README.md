# AmneziaWG Docker runtime image

This image is built locally from the official AmneziaWG upstream projects. It is not pulled from an unverified third-party registry.

Pinned upstream sources:
- `amneziawg-go`: commit `b5928efb6ca19f0153958460c3d141f04abc5c2e`
- `amneziawg-tools`: commit `ee0f0a9aa34ff0a0da4b3433b9512781cfe02843` (3.1 release)

Build from the repository root:

```bash
docker build -f docker/amneziawg/Dockerfile -t amnezia-panel/awg:3.1.20260812 .
```

The runtime image contains the AmneziaWG tools (`awg`, `awg-quick`) and compatibility aliases (`wg`, `wg-quick`), plus the official AmneziaWG userspace fallback. It intentionally does not install the separate `wireguard-tools` package: that package would create the same `wg` paths before the aliases are added. The AmneziaWG tools are WireGuard-compatible for the standard profile form used by this panel. The entrypoint brings up one interface and performs `wg-quick down` / `awg-quick down` when Docker sends a stop signal.

The panel's Docker runtime uses a per-profile bridge-network container, publishes only that profile's UDP listen port, mounts the generated config read-only at `/etc/amnezia-panel/<interface-name>.conf`, grants only `NET_ADMIN`, maps `/dev/net/tun` only when the host device exists, drops all other Linux capabilities, uses a read-only root filesystem and sets `no-new-privileges`. The interface-name filename is intentional: `wg-quick` / `awg-quick` derive the interface name from the config filename, and the live management API must address that same interface. The runtime supports live peer add/revoke, stats and expiry/quota enforcement through Bollard exec; PSKs enter over exec stdin and live only in a mode-0600 file on the container `/run` tmpfs. It does not use Docker `privileged: true`, host networking, the Docker socket inside the VPN container, or `SYS_MODULE`.

Docker still controls a high-privilege host daemon. Only administrators who trust the panel and Docker daemon should enable `DOCKER_RUNTIME_ALLOW_MUTATIONS=true`.
