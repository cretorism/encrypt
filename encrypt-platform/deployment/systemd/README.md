# Systemd Unit Templates

- `encrypt-control-plane.service.example` — Optional Laravel scheduler/queue runner for DietPi control plane.
- `encrypt-platform-containerd.service.example` — Dedicated isolated `containerd` using `/run/encrypt-platform/containerd.sock` and `/var/lib/encrypt-platform/containerd`.
- `encrypt-platform-dockerd.service.example` — Dedicated isolated `dockerd` using `/run/encrypt-platform/docker.sock`, `/var/lib/encrypt-platform/dockerd`, and the isolated `containerd` socket.
- `encrypt-platform-app@.service.example` — Client VPS daemon supervising a licensed `.secure` deployment on a loopback port (default `127.0.0.1:18080`).

## Operational Notes
- `encrypt-platform-containerd.service.example` and `encrypt-platform-dockerd.service.example` coexist with host `docker.service` / `containerd.service` without modifying or restarting them.
- `encrypt-platform-dockerd.service.example` pairs with `dockerd.json` (`"bridge": "none"`) so the isolated daemon never creates or reuses `docker0`.
- When upgrading via `install-isolated-runtime.sh --apply --upgrade`, a failed replacement removes any temporary Buildx builder, restores backed-up unit files, runs `daemon-reload`, restarts previously active services (`containerd` before `dockerd`), preserves timestamped backups and inactive/disabled services, and explicitly reports any rollback errors.
- **Firewall disclosure & Tailscale preservation:** Encrypt Platform does not directly edit firewall policy or touch Tailscale (`ts-*`). Docker bridge networking may create host firewall/NAT rules when the isolated daemon starts or creates Compose networks. Installer rollback removes only empty Docker-owned chains and exact allowlisted jumps created after its pre-start snapshot (independently for IPv4/IPv6) and fails closed on unexpected rules.
- **containerd CRI warnings:** When `io.containerd.cri.v1.runtime` and `io.containerd.cri.v1.images` are disabled on containerd 2.x, sandbox-controller dependency warnings in logs are expected and harmless for Docker Engine workloads, which use containerd's native gRPC API rather than Kubernetes CRI.
- `encrypt-platform-app@.service.example` orders startup after `encrypt-platform-dockerd.service` (the isolated daemon, not the host's system `docker.service`).
- `LimitCORE=0` suppresses supervisor and daemon core dumps; containers also enforce `ulimits.core: 0`.
- `Restart=on-failure` restarts the supervisor after unexpected exits. On startup, the supervisor acquires the per-deployment lock, runs fail-closed cleanup of any stale container/tmpfs mount, re-validates the lease, checks available RAM, re-decrypts to `tmpfs`, and resumes supervision.
