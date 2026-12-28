# Systemd Unit Templates

- `encrypt-control-plane.service.example` — Optional Laravel scheduler/queue runner for DietPi control plane.
- `encrypt-platform-app@.service.example` — Client VPS daemon supervising a licensed `.secure` deployment on a loopback port (default `127.0.0.1:18080`).

## Operational Notes
- `encrypt-platform-app@.service.example` orders startup after `encrypt-platform-dockerd.service` (the isolated daemon, not the host's system `docker.service`).
- `LimitCORE=0` suppresses supervisor core dumps; containers also enforce `ulimits.core: 0`.
- `Restart=on-failure` restarts the supervisor after unexpected exits. On startup, the supervisor acquires the per-deployment lock, runs fail-closed cleanup of any stale container/tmpfs mount, re-validates the lease, checks available RAM, re-decrypts to `tmpfs`, and resumes supervision.
