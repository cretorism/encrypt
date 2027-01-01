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
- **Trusted runtime-image build networking:** Because `"bridge": "none"` disables the default `bridge` network, `install-isolated-runtime.sh --apply --build-image` builds `Dockerfile.laravel.template` via a uniquely named temporary Buildx `docker-container` builder pinned to `unix:///run/encrypt-platform/docker.sock` (via sanitized `env -i` environment, no `--use`) with `--driver-opt network=host` and `--buildkitd-flags '--allow-insecure-entitlement network.host'`, invoked with `--allow network.host --network host --load`. The temporary builder is removed on both success and failure; if removal fails, its name is retained so `rollback()` retries cleanup before stopping `encrypt-platform-dockerd.service`. Original build failure exit codes are preserved. Host networking is **never** granted to deployed Laravel application containers or runtime Compose files.
- **Rollback firewall cleanup & limitations (Stage A4.3):**
  - When `dockerd` starts during an installation that later fails, Docker Engine leaves firewall scaffolding behind (`filter`: `DOCKER`, `DOCKER-BRIDGE`, `DOCKER-CT`, `DOCKER-FORWARD`, `DOCKER-INTERNAL`, `DOCKER-USER`; `nat`: `DOCKER`). Normal successful installation and normal systemd shutdown intentionally leave Docker's chains in place because the isolated daemon continues to manage them.
  - Before making changes, the installer snapshots IPv4 (`iptables-nft`/`iptables`) and IPv6 (`ip6tables-nft`/`ip6tables`) independently (`no`, `yes`, or `unknown`). Cleanup is permitted **only** when that family's pre-install snapshot is `no` (known absent); `yes` or `unknown` preserves the existing firewall state so pre-existing rules from another run or operator are never guessed away.
  - Before touching any rule, cleanup requires isolated `encrypt-platform-dockerd.service`, host `docker.service`, **and** host `docker.socket` to all be verifiably `inactive` or `failed` (failing closed if any is active, transitioning, unreachable, or unknown).
  - Cleanup validates **both** `filter` and `nat` tables before issuing any mutation for that family. Only these exact allowlisted references and empty chains are eligible:
    - External `filter` jumps: `FORWARD -> DOCKER-USER`, `FORWARD -> DOCKER-FORWARD`
    - Internal `filter` jumps: `DOCKER-FORWARD -> DOCKER-CT`, `DOCKER-FORWARD -> DOCKER-INTERNAL`, `DOCKER-FORWARD -> DOCKER-BRIDGE`
    - External `nat` jumps: `PREROUTING -m addrtype --dst-type LOCAL -j DOCKER`, IPv4 `OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER`, IPv6 `OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER` (or `OUTPUT -m addrtype --dst-type LOCAL -j DOCKER`)
    - Deletion order (via `-D` external → `-D` internal → `-X` chain): `DOCKER-USER`, `DOCKER-BRIDGE`, `DOCKER-INTERNAL`, `DOCKER-CT`, `DOCKER-FORWARD`, `DOCKER` (plus empty-only legacy `DOCKER-ISOLATION-STAGE-1`/`DOCKER-ISOLATION-STAGE-2` if ever present with zero rules/references), and `nat` `DOCKER`.
  - If any unexpected rule exists inside a Docker chain (including `DOCKER-USER` or `nat` `DOCKER`), any unexpected external/internal or duplicate reference exists, or any Tailscale-adjacent Docker reference is found, cleanup **fails closed** with zero mutations for that family and prints the exact lines for manual inspection. IPv4 and IPv6 cleanup succeed or fail independently.
  - Cleanup never flushes tables or chains (`-F`), never uses raw `nft` commands on `iptables-nft` tables, and never modifies Tailscale (`ts-input`, `ts-forward`, `ts-postrouting`), marks, or unrelated firewall rules.
  - Note: `deployment/ubuntu/test-installer-rollback.sh` exercises these paths against stateful mocks only; mocked tests do **not** prove live firewall correctness on a real host.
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
