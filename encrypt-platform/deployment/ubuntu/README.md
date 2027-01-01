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
- **Strict IPv4 loopback binding:** `listen_addr` must be a canonical IPv4 loopback address (`127.0.0.0/8`) with TCP port `1..65535` (default `127.0.0.1:18080`). Wildcards (`0.0.0.0`, `::`), IPv6 (`::1`), public IPs, and malformed values are rejected at config load/save and immediately before Compose generation.

## Network Isolation & Host Firewall Interaction
- Isolated `dockerd.json` sets `"bridge": "none"` so the isolated daemon never creates or reuses the host's `docker0` interface.
- Compose user-defined bridge networks (`encp_<slug>_default`) allocate `/24` subnets from `default-address-pools` (default `10.244.0.0/16`, configurable via `--pool-base` / `--pool-size` and `docker_address_pool_base` / `docker_address_pool_size`).
- Both `install-isolated-runtime.sh` and `encrypt_platform doctor` **require** both `/proc/net/route` inspection (readable, non-empty, valid header) and `ip -4 -o addr show` execution (binary present, exit 0, at least one parseable IPv4 CIDR). Missing or failing checks fail safely (`network_preflight_failed`) instead of assuming no conflicts.
- Validated pools are checked against RFC1918 bounds, `172.17.0.0/16` (default `docker0`), kernel routes, and IPv4 interface addresses, refusing conflicting configurations (`network_conflict`).
- **Firewall disclosure & Tailscale preservation:** Encrypt Platform does not directly edit host firewall policy or touch Tailscale (`ts-input`, `ts-forward`, `ts-postrouting`). Docker bridge networking may create host firewall/NAT rules (`DOCKER`, `DOCKER-BRIDGE`, `DOCKER-CT`, `DOCKER-FORWARD`, `DOCKER-INTERNAL`, `DOCKER-USER`, and `nat` `DOCKER`) when the isolated daemon starts or creates networks.
- **Trusted runtime-image build networking:** Because `"bridge": "none"` disables the default `bridge` network, `install-isolated-runtime.sh --apply --build-image` builds `Dockerfile.laravel.template` via a temporary Buildx `docker-container` builder pinned to `unix:///run/encrypt-platform/docker.sock` with `--driver-opt network=host` and `--buildkitd-flags '--allow-insecure-entitlement network.host'`, invoked with `--allow network.host --network host --load`. The temporary builder is removed on both success and failure. Host networking is **never** granted to deployed Laravel application containers.
- **Rollback firewall cleanup & limitations:**
  - Before starting the isolated daemon, the installer snapshots IPv4 (`iptables-nft`/`iptables`) and IPv6 (`ip6tables-nft`/`ip6tables`) independently for pre-existing Docker chains.
  - On rollback of a daemon started by the **current** run (only after confirming both `encrypt-platform-dockerd.service` and host `docker.service` are inactive, and only if that family had zero Docker chains beforehand), cleanup removes **only** exact allowlisted jump rules (`FORWARD` jumps to `DOCKER-USER`/`DOCKER-FORWARD`, `nat` `PREROUTING`/`OUTPUT` jumps to `DOCKER`) and verified-empty Docker-owned chains. It never flushes tables/chains and never touches `ts-*` chains or jumps.
  - If any Docker chain is non-empty or any unexpected reference (including `POSTROUTING` or Tailscale-adjacent rules) exists, cleanup **fails closed**, preserves the rules, and prints the exact lines for manual inspection.
  - Normal successful shutdown does **not** delete Docker's chains while the daemon is managed by systemd; if Docker left empty chains from a prior failed run before this installer started, the snapshot sees them and preserves them rather than guessing ownership.
- **Inspecting rules (read-only):**
  - `sudo iptables-nft -t filter -S && sudo iptables-nft -t nat -S`
  - `sudo ip6tables-nft -t filter -S && sudo ip6tables-nft -t nat -S`
  - `sudo nft list ruleset` (nftables backends)
- **Safely removing only Encrypt Platform-owned networks:**
  - First stop deployments (`encrypt_platform stop --slug <slug>`), which removes only that deployment's `encp_<slug>` Compose resources via `/run/encrypt-platform/docker.sock`.
  - List isolated networks: `sudo DOCKER_HOST=unix:///run/encrypt-platform/docker.sock docker --host unix:///run/encrypt-platform/docker.sock network ls`
  - Remove only `encp_*` networks via `/run/encrypt-platform/docker.sock`. Never run destructive cleanup against `/var/run/docker.sock`.

## Coherent Installation Sequence (Stage A4 / A4.1 / A4.2)
`encrypt_platform install` prepares config, directories, and device identity **only**; it does **not** install systemd daemons or build the runtime image, and the host is **not** deployment-ready until `encrypt_platform doctor` reports `Readiness : ready`.

1. Preview isolated daemon setup without modifying the host:
   `./deployment/ubuntu/install-isolated-runtime.sh --print-only --build-image`
2. Install isolated `encrypt-platform-containerd` and `encrypt-platform-dockerd` services and build the shared runtime image (requires root, `ip`, and Buildx for `--build-image`; refuses overwriting existing units without `--upgrade`; preserves operator-managed `containerd.toml`/`dockerd.json`; never touches host `docker.service`, `containerd.service`, Tailscale, swap, or sysctl):
   `sudo ./deployment/ubuntu/install-isolated-runtime.sh --apply --build-image`
   - Under `--upgrade`, timestamped backups are saved under `/var/lib/encrypt-platform/backups/<timestamp>/` and are never deleted on rollback.
   - If installation or upgrade fails (including partial `systemctl` failures), rollback removes any temporary Buildx builder, stops/disables only previously inactive/disabled services whose start/enable was attempted, runs guarded fail-closed IPv4/IPv6 firewall cleanup (only if this run started `dockerd` and that family had no pre-existing Docker chains), restores backed-up unit files, runs `daemon-reload`, restarts only previously active services whose unit was replaced or restarted (`containerd` before `dockerd`), removes only files/empty directories created by the current run, and explicitly reports any rollback error instead of claiming silent success.
3. Prepare runtime config, directories, and device identity:
   `sudo encrypt_platform install --server https://license.example.com`
   (Optional: pass `--write-runtime-assets` to generate reference configs/unit templates under `/etc/encrypt-platform/` without modifying `/etc/systemd/system/`.)
4. Verify full readiness (read-only):
   `sudo encrypt_platform doctor --config /etc/encrypt-platform/config.json`
   `doctor` distinctly reports: `prerequisites_missing`, `services_not_installed`, `services_stopped`, `isolation_failed`, `network_preflight_failed`, `network_conflict`, `compose_unavailable`, `runtime_image_missing`, or `ready`.
5. Enroll Control Plane trust (production requires key/fingerprint pinning):
   `sudo encrypt_platform trust --server https://license.example.com --pin-fingerprint <sha256:...>`
