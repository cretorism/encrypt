# Ubuntu Client VPS Deployment Templates

Target hardware: **Ubuntu 22.04/24.04 LTS, 6 GB RAM, ~3 TB storage**.
Existing client services and existing Docker daemon MUST remain untouched.

## Cloudflare Tunnel on Client VPS
Route the client's public domain to `http://127.0.0.1:18080` in the client's existing `cloudflared` ingress config.

## Key Paths
- Binary: `/usr/local/bin/encrypt_platform`
- Primary runtime config: `/etc/encrypt-platform/config.json` (`0600`, written by `encrypt_platform install`; template: `config.json.example`)
- Optional systemd env overrides: `/etc/encrypt-platform/overrides.env` (`0600`, template: `env.runtime.example`)
- Trust bundle & identity keys: `/etc/encrypt-platform/trust.json`, `/etc/encrypt-platform/identity/` (`0700`)
- Volatile RAM tmpfs, isolated socket & Docker client config: `/run/encrypt-platform/` (`0700`), `/run/encrypt-platform/docker-config/` (`0700`)
- Persistent data, leases & isolated Docker root: `/var/lib/encrypt-platform/`

## Runtime Security Hardening (Stage A3)
- **Mandatory supervision:** `encrypt_platform open` and `encrypt_platform daemon` always remain running under an exclusive per-deployment lock (`supervisor.lock`) to enforce heartbeats, renewals, expiry, and revocation. Containers are created with `restart: "no"` so Docker never restarts an unlicensed workload after a crash or reboot.
- **Fail-closed shutdown:** Stopping or revoking stops the container, force-kills if still listed as running, verifies zero containers remain, unmounts `tmpfs`, verifies removal from `/proc/mounts`, and only then removes volatile directories and `compose.yml`. State is preserved for retry if any step fails.
- **Docker & containerd isolation:** Commands use a sanitized minimal environment (stripping `DOCKER_CONTEXT`, `DOCKER_HOST`, `COMPOSE_*`, `LD_PRELOAD`), a dedicated `DOCKER_CONFIG`, explicit `--host unix://...`, trusted system binary paths, and refuse system Docker/containerd paths (`/var/run/docker.sock`, `/run/docker.sock`, `/var/lib/docker`, `/var/run/containerd/containerd.sock`, `/run/containerd/containerd.sock`, `/var/lib/containerd`) or symlinks. The runtime verifies `docker info` reports the configured `docker_data_root`.
- **Non-root containers:** Workloads run as `10001:10001` (UID/GID `0` is refused) with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `ulimits.core: 0`, and `memswap_limit` equal to `mem_limit`.
- **Memory & swap protection:** `MemAvailable` is checked against `tmpfs` size plus `min_available_memory_mb` (default `512` MB) before mounting. On kernels `>= 6.4`, `tmpfs` is mounted with `noswap`; on older kernels with active swap, startup emits a warning unless `require_no_swap: true` is set.
- **Control-plane private keys:** Server key custody files (`/etc/encrypt-control-plane/keys/*.key`) must be regular non-symlink files with owner-only permissions (`0400` recommended; no group/world bits) owned by the service UID or root (configurable via `ENCRYPT_KEY_OWNER_UID`).

## Isolated Runtime Setup (Stage A4 — Opt-In)
1. Preview planned actions without modifying the host:
   `./deployment/ubuntu/install-isolated-runtime.sh --print-only --build-image`
2. Apply as root (installs ONLY `encrypt-platform-containerd` and `encrypt-platform-dockerd`; never touches host Docker/containerd, swap, firewall, or sysctl):
   `sudo ./deployment/ubuntu/install-isolated-runtime.sh --apply --build-image`
3. Verify portability and isolation readiness:
   `sudo encrypt_platform doctor --config /etc/encrypt-platform/config.json`
4. You can also generate isolated configs and unit templates under `/etc/encrypt-platform/` without editing `/etc/systemd/system/`:
   `sudo encrypt_platform install --server https://license.example.com --write-runtime-assets`
