# Decrypted OCI Image Storage Lifecycle Design

> **Status:** Approved Architecture — **Option 1: `oci-ephemeral-app`** (selected for Stage B & Stage C).  
> **Target client VPS:** Ubuntu 22.04/24.04 LTS, **6 GB RAM**, **~3 TB disk**, existing client services and existing Docker daemon untouched.

---

## 1. Selected Architecture: Option 1 — `oci-ephemeral-app`

1. **Shared trusted base runtime image on persistent disk:**
   - Public, non-proprietary OS/runtime layers (Alpine/Debian, PHP-FPM, Nginx, Supervisor, PHP extensions) reside once in the dedicated isolated Docker daemon's `data-root` (`/var/lib/encrypt-platform/dockerd`).
   - Zero proprietary application code is baked into or loaded into this shared base image.
2. **Proprietary application payload stays encrypted at rest:**
   - Proprietary Laravel application source, vendor dependencies, and compiled frontend assets (`public/build`) remain encrypted inside the `.secure` artifact on disk.
   - **Hard rule:** Proprietary plaintext application layers must **NEVER** be imported via `docker load` into persistent Docker/containerd storage.
3. **Bounded RAM-backed execution (`tmpfs`):**
   - At runtime startup (`encrypt_platform open` / `daemon`), the application payload is decrypted directly into a bounded per-deployment RAM-backed `tmpfs` mount (`/run/encrypt-platform/apps/<slug>/app`) and mounted **read-only (`:ro`)** into the container.
   - No temporary plaintext `.tar` archive or extracted application files are staged in `/tmp` or on persistent disk.
4. **Separate persistent application data:**
   - Client-owned mutable data lives outside the encrypted release payload on persistent storage:
     - `/var/lib/encrypt-platform/data/<slug>/storage/app`
     - `/var/lib/encrypt-platform/data/<slug>/storage/logs`
     - `/var/lib/encrypt-platform/data/<slug>/.env`
     - Optional database volumes under `/var/lib/encrypt-platform/data/<slug>/db`
   - Laravel writable cache/session/view directories (`bootstrap/cache`, `storage/framework/{cache,sessions,views}`) use bounded container-local `tmpfs` mounts.
5. **Isolated dedicated Docker daemon:**
   - Uses `/run/encrypt-platform/docker.sock` and `/var/lib/encrypt-platform/dockerd`.
   - Never modifies `/etc/docker/daemon.json`, `/var/run/docker.sock`, `/var/lib/docker`, or the client's existing Docker service.
6. **Optional `dm-crypt` fallback (future, NOT default):**
   - If a future deployment requires a custom self-contained runtime image whose OS/binary layers are themselves proprietary, an optional `oci-dmcrypt` mode (per-deployment LUKS2 loopback volume keyed from the lease DEK) may be added as a separate opt-in mode. It is **not** the default for Phase 1.

---

## 2. Why `docker load` Is NOT Safe for Proprietary Layers

When `docker load` runs against a persistent Docker daemon:
- Docker/containerd unpacks **all uncompressed image layers** into its persistent `data-root` (`overlay2` / containerd content and snapshotter stores).
- Even if the temporary decrypted `.tar` file is deleted immediately afterwards, plaintext proprietary files remain on disk across stops and reboots until explicitly removed and garbage-collected.
- Mounting the **entire** Docker `data-root` on `tmpfs` is unsafe on a 6 GB RAM VPS because image unpacking requires up to **2× layer peak** per app and would risk exhausting RAM under multiple deployments.

Keeping the shared runtime base image on persistent disk and the proprietary application payload separately encrypted → decrypted to bounded per-app `tmpfs` avoids **both** persistent plaintext leakage and OOM risk.

---

## 3. Swap, Core Dumps, Memory Limits & Honest Security Boundaries

### Swap Risk (`tmpfs` → Disk)
- Standard Linux `tmpfs` pages **can be paged out to disk swap space** under memory pressure, which would silently write plaintext proprietary code to the swap partition/file.
- **Required mitigations (Stage C installer & runtime checks):**
  - Detect active swap (`swapon --show` / `/proc/swaps`) during `install` and `open` and warn clearly when swap is enabled on unencrypted disk.
  - Set container cgroup `memory.swap.max=0` (`memswap_limit` equal to `mem_limit`) so container worker processes cannot swap decrypted PHP memory to disk.
  - On kernels `>= 6.4` (e.g., Ubuntu 24.04 / 22.04 HWE 6.8), prefer mounting app `tmpfs` with the `noswap` mount option when supported; fall back cleanly with an operator warning on older kernels (e.g., 5.15) where `noswap` is unsupported.
  - Recommend encrypted swap or disabling swap (`swapoff`) for strict deployments where available RAM permits.

### Core Dumps & Temporary Plaintext Files
- Disable core dumps for `encrypt_platform` and managed app containers (`LimitCORE=0` in systemd units and `ulimits.core: 0` in container config) so crashes do not dump decrypted DEKs or PHP code to disk.
- Recommend `fs.suid_dumpable=0` in Ubuntu host hardening guidance.
- Stream decrypted payload bytes directly to the volatile `tmpfs` mount (never to `/tmp` or `/var/tmp` on persistent disk). Any intermediate staging file used for hash verification before extraction MUST reside inside the bounded `tmpfs` workspace itself and be unlinked immediately on success or error.

### Memory Limits & Actual Available-Memory Checks
- Target memory budget on a **6 GB RAM VPS** (3 simultaneous deployments):

| Consumer | Typical Footprint | Notes |
| --- | --- | --- |
| Ubuntu OS + kernel + existing client services + existing Docker | ~1,800 MB | Untouched baseline estimate |
| Dedicated `encrypt-platform` `dockerd` + `containerd` | ~150–220 MB | Shared across all managed apps |
| `encrypt_platform` supervisor process(es) | ~30–60 MB | Lightweight Go binaries |
| App 1 (`tmpfs` payload + container `mem_limit: 768m`) | ~200 MB `tmpfs` + ~350–512 MB RSS | Independent quota |
| App 2 (`tmpfs` payload + container `mem_limit: 768m`) | ~200 MB `tmpfs` + ~350–512 MB RSS | Independent quota |
| App 3 (`tmpfs` payload + container `mem_limit: 768m`) | ~200 MB `tmpfs` + ~350–512 MB RSS | Independent quota |
| **Total typical active footprint** | **~3.6–4.3 GB** | **~1.7–2.4 GB headroom** |

- Before mounting a new `tmpfs` or launching a container, Stage C must read `/proc/meminfo` (`MemAvailable`) and refuse startup if launching would push available memory below a configurable safety floor (e.g., 512 MB).
- Each deployment enforces independent `tmpfs` size caps (`recommended_tmpfs_mb`, bounded by `max_tmpfs_mb`), container `mem_limit`, CPU quotas, and persistent data storage quotas where configured.

### Cleanup After Crashes, Shutdown, Removal & Reboot
- **Normal stop / removal:** Stop container → unmount and remove `/run/encrypt-platform/apps/<slug>/app` and its volatile staging directory. On server revocation (`stop_revoke`), also remove the cached local lease file. Persistent data under `/var/lib/encrypt-platform/data/<slug>` is always preserved unless explicitly purged by the operator.
- **Startup / crash recovery:** On every `open` / `daemon` start, inspect `/run/encrypt-platform/apps/<slug>/` for stale staging files or orphaned `tmpfs` mounts from an earlier crash, tear them down cleanly, verify lease validity and artifact digests, and only then mount a fresh `tmpfs` and decrypt.
- **Reboot recovery:** Because `tmpfs` is volatile RAM, a reboot automatically leaves zero decrypted application files in `/run/encrypt-platform/`. On boot, `encrypt-platform-dockerd.service` starts first, followed by `encrypt-platform-app@<slug>.service`, which re-validates the lease (within expiry + 24h grace or via online renewal), re-checks `MemAvailable`, re-decrypts into RAM `tmpfs`, binds the deployment's loopback port (default `127.0.0.1:18080` for the first deployment, distinct loopback ports for additional deployments), and resumes supervision.

### File Deletion vs. Secure Erasure (Honest Limits)
- **Deleting/unlinking a file or unmounting `tmpfs` is NOT cryptographically guaranteed secure erasure.**
- Overwriting or calling `clear()` on Go byte slices reduces casual exposure window, but **cannot guarantee** physical erasure from:
  - Go garbage collector heap copies created during string/slice conversion or reallocation.
  - Linux kernel page cache, Slab allocator buffers, or unzeroed freed RAM pages.
  - Swap space if swap was active without `noswap` / encryption.
  - SSD flash wear-leveling blocks if plaintext ever touched disk (which is why Stage B/C avoid writing proprietary plaintext to disk in the first place).
- Phase 1 therefore **minimizes plaintext persistence** rather than claiming guaranteed secure erasure where the operating system and hardware cannot guarantee it.

---

## 4. Threat Boundary Summary

- **Protects against:** Casual copying of `.secure` artifacts, offline inspection of VPS disks after shutdown/reboot, tampering with artifacts/manifests/leases, and accidental leakage into persistent Docker storage.
- **Does NOT protect against:** A hostile VPS root administrator actively inspecting live RAM, mounted `tmpfs`, or running container processes during execution.

## 5. Stage A3 Runtime Controls Implemented (Option 1 Pre-Hardening)

- **Archive extraction limits:** Bounded encrypted payload (`512 MiB`), compressed archive (`512 MiB`), expanded total (`1 GiB`, clamped to the deployment's `tmpfs` size), entry count (`50,000`), file count (`40,000`), per-file size (`64 MiB`), path length (`512`), and depth (`32`). Duplicate normalized paths, hardlinks, escaping paths, symlink parent traversal, and symlinks (by default) are rejected; any error clears partially extracted contents inside the mountpoint without deleting the mountpoint itself.
- **Non-root container execution:** Both `WriteIsolatedCompose` and the Docker/Compose reference templates enforce `10001:10001` (refusing UID/GID `0`), `restart: "no"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `ulimits.core: 0`, and `memswap_limit` equal to `mem_limit`.
- **Fail-closed supervision & cleanup:** `open` and `daemon` share the same mandatory supervision loop under a per-deployment exclusive `flock`, verify container stop (with force-kill fallback) and `/proc/mounts` unmount before removing directories or `compose.yml`, and preserve state for retry whenever cleanup fails.
