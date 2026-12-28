# Encrypt Platform — System Architecture (Phase 1)

**Status:** Stage 1 — Architecture & Specification  
**Version:** 1.0.0-draft  
**Scope:** Standalone Licensing & Application Protection System (Independent Repository)

---

## 1. Purpose & Design Goals

Encrypt Platform enables a software vendor to package, encrypt, sign, license, and deploy PHP/Laravel applications onto client-controlled Ubuntu servers while maintaining central license control and release integrity.

Core product workflow:

```text
Developer machine:
  encrypt my_laravel_full_app_folder
  → produces: my_laravel_full_app_folder.secure

Client VPS:
  encrypt_platform install
  encrypt_platform open my_laravel_full_app_folder.secure
  → contacts Licensing Server
  → validates license, installation identity, and Ed25519 manifest signature
  → obtains wrapped Data Encryption Key (DEK) and 14-day signed lease
  → decrypts payload into bounded RAM-backed tmpfs
  → starts isolated container stack bound ONLY to 127.0.0.1:18080
```

Existing client services and any pre-installed Docker Engine remain untouched. Cloudflare Tunnel on the client VPS forwards the client domain to `http://127.0.0.1:18080`.

---

## 2. Three Independently Deployable Components

| Component | Technology | Deployment Target | Binary / Service |
| --- | --- | --- | --- |
| **Control Plane Backend** | Laravel 11+ (PHP 8.3+) | DietPi (Celeron, 4 GB RAM) behind Cloudflare Tunnel | PHP-FPM + Nginx/Caddy + DB |
| **Control Plane Frontend** | React 19 + TypeScript + Vite | Served statically by Control Plane web server | Static SPA (`dist/`) |
| **Developer CLI** | Go 1.22+ | Developer Linux workstation (i3, 8 GB RAM) | Static binary `encrypt` |
| **Client Runtime** | Go 1.22+ | Client VPS (Ubuntu, 6 GB RAM, 3 TB disk) | Static binary `encrypt_platform` + systemd |

No component depends on AI Studio services or Node.js at production runtime.

---

## 3. Target Hardware Budgets & Tuning

### 3.1 Developer Machine (Ubuntu, Intel Core i3, 8 GB RAM)
- Builds Go binaries (`GOOS=linux GOARCH=amd64`), runs Laravel locally (`php artisan serve` or SQLite), runs Vite dev server, packages `.secure` artifacts.
- Peak RAM during `encrypt` packaging of a 200 MB Laravel app: **< 64 MiB** (streaming tar + zstd + 4 MiB chunked AES-256-GCM).

### 3.2 Licensing Server (DietPi, Intel Celeron, 4 GB RAM, Cloudflare Tunnel)
- Minimal footprint:
  - PHP-FPM `pm = ondemand`, `pm.max_children = 6`, `memory_limit = 128M`.
  - Database: **SQLite (WAL mode)** default for single-node simplicity, or **MariaDB** tuned with `innodb_buffer_pool_size = 256M` (all migrations remain SQL-portable).
  - Queue & cache: `database` driver (no mandatory Redis/Memcached daemon).
  - Web server: Caddy or Nginx listening on `127.0.0.1:8080` behind existing `cloudflared`.
- Expected idle RAM: **< 350 MiB** (leaves > 3 GB free).
- Licensing endpoints never stream `.secure` archives; they only exchange small signed JSON envelopes (< 16 KiB).

### 3.3 Client VPS (Ubuntu, 6 GB RAM, ~3 TB Storage)
- **Decrypted application code** resides on bounded RAM-backed `tmpfs` (default `512M`, configurable per release up to `1024M` with `mode=0700,nosuid,nodev`).
- **Persistent data** (`storage/app`, `storage/logs`, uploads, local DB if bundled, runtime `.env`) resides on disk under `/var/lib/encrypt-platform/data/<project_slug>/` (utilizing the 3 TB disk).
- **Container runtime** uses an isolated instance (`containerd` or secondary `dockerd` with `--data-root /var/lib/encrypt-platform/dockerd` and socket `/run/encrypt-platform/docker.sock`) so the client's existing `/var/run/docker.sock`, images, networks, and systemd services are never modified.
- **Network binding:** Application HTTP ingress binds exclusively to `127.0.0.1:18080`.
- **Memory headroom:** 512 MB tmpfs + ~512–1024 MB PHP/Nginx container + ~64 MB `encrypt_platform` daemon ≈ **1.1–1.6 GB total**, leaving > 4 GB for existing client services.

---

## 4. High-Level Architecture Diagram

```text
+-------------------------------------------------------------------------+
| DEVELOPER WORKSTATION (Ubuntu, i3, 8 GB)                                |
|                                                                         |
|  [my_laravel_full_app_folder]                                           |
|        |                                                                |
|        v  (encrypt CLI — Go)                                            |
|  1. Detect Laravel structure & validate exclusions                      |
|  2. Build deterministic tar.zst archive (code + vendor, no .env/data)   |
|  3. Generate random 256-bit DEK per release                             |
|  4. Chunked AES-256-GCM encryption (4 MiB chunks, deterministic nonce)  |
|  5. Wrap DEK using Server X25519 KEK public key (envelope encryption)   |
|  6. Canonicalize manifest (RFC 8785 JCS) & sign with Release Ed25519    |
|  7. Output: my_laravel_full_app_folder.secure                           |
|  8. Register release metadata & wrapped DEK with Control Plane API      |
+------------------------------------+------------------------------------+
                                     | HTTPS (via Cloudflare Tunnel)
                                     v
+-------------------------------------------------------------------------+
| LICENSING SERVER / CONTROL PLANE (DietPi, Celeron, 4 GB)                |
|                                                                         |
|  Cloudflare Tunnel -> Nginx/Caddy (127.0.0.1:8080)                      |
|     ├── React Dashboard (static SPA, admin management via Sanctum)      |
|     └── Laravel API                                                     |
|          ├── /api/v1/admin/*     (Projects, Clients, Licenses, Audits)  |
|          ├── /api/v1/dev/*       (Release registration, key bundle)     |
|          └── /api/v1/runtime/*   (Activate, Lease Renew, Heartbeat)     |
|                                                                         |
|  Key Custody:                                                           |
|     ├── Server X25519 KEK (unwraps release DEK in memory only)          |
|     ├── Ed25519 Licensing Signing Key (signs 14-day lease documents)    |
|     └── Ed25519 Release Trust Registry (public keys for manifest check) |
|                                                                         |
|  Database (SQLite WAL / MariaDB / PostgreSQL)                           |
+------------------------------------+------------------------------------+
                                     | HTTPS (via Cloudflare Tunnel)
                                     v
+-------------------------------------------------------------------------+
| CLIENT VPS (Ubuntu, 6 GB RAM, 3 TB Storage)                             |
|                                                                         |
|  [Existing Client Services & Existing Docker — COMPLETELY UNTOUCHED]    |
|                                                                         |
|  Cloudflare Tunnel -> 127.0.0.1:18080                                   |
|                            |                                            |
|  encrypt_platform daemon (Go, systemd)                                  |
|     ├── Verifies .secure header + Ed25519 manifest signature locally    |
|     ├── Holds installation Ed25519 + X25519 identity keypair            |
|     ├── Obtains signed 14-day lease + device-wrapped DEK                |
|     ├── Unwraps DEK in memory only (zeroed after decryption)            |
|     ├── Decrypts payload to RAM tmpfs (/run/encrypt-platform/apps/...)  |
|     ├── Mounts app code READ-ONLY into isolated runtime container       |
|     ├── Mounts persistent data (/var/lib/encrypt-platform/data/...) RW  |
|     ├── Exposes HTTP ONLY on 127.0.0.1:18080                            |
|     ├── Auto-renews lease after 50% TTL (7 days); monitors health       |
|     └── On stop/revoke/expiry: stops container & wipes tmpfs            |
+-------------------------------------------------------------------------+
```

---

## 5. Cryptographic Architecture

### 5.1 Primitives (Standard Library / Audited Packages Only)
- **Payload Encryption:** `AES-256-GCM` with 4 MiB chunks, unique 8-byte random `nonce_prefix` per release combined with 4-byte big-endian chunk index (`12-byte nonce`), bound via AAD to header magic, spec version, release ID, chunk index, total chunks, and finality flag.
- **Manifest Integrity & Origin:** `Ed25519` over RFC 8785 (JCS) canonicalized JSON manifest.
- **Envelope Encryption (Key Wrapping):** `X25519` ephemeral-static ECDH + `HKDF-SHA256` + `AES-256-GCM` (RFC 9180-style sealed box).
  1. During packaging, CLI seals the random 32-byte `DEK` to the **Control Plane Server KEK public key** (`X25519`). Only the Control Plane can unwrap it.
  2. During runtime activation/renewal, the client runtime proves possession of its **Installation identity keypair** (`Ed25519` signature over a server-issued nonce) and supplies its **Installation `X25519` public key**.
  3. The Control Plane verifies the license, unwraps the release `DEK` in memory, immediately re-seals it to the **Installation `X25519` public key** (with `lease_id`, `release_id`, and `installation_id` in AEAD AAD), zeros the plaintext `DEK` buffer, and returns the signed lease JSON.
  4. Result: **even though Cloudflare Tunnel terminates TLS, Cloudflare never observes a plaintext `DEK` in transit during publish or activation.**
- **Master Key at Rest (Control Plane):** Server `KEK` and `Ed25519` private keys are loaded from environment-protected root-only key files (`0400`) encrypted with a passphrase or systemd `LoadCredentialEncrypted`, never stored in the database or source repository.

### 5.2 Key Separation
| Key | Algorithm | Owner | Purpose |
| --- | --- | --- | --- |
| Release DEK | 256-bit random | Unique per release | Encrypts `.secure` payload chunks |
| Release Signing Key | Ed25519 | Developer / CI | Signs release manifest |
| Server KEK | X25519 | Control Plane | Unwraps DEK submitted by CLI |
| Licensing Signing Key | Ed25519 | Control Plane | Signs 14-day lease documents & trust bundle |
| Installation Auth Key | Ed25519 | Client VPS | Proves device identity on nonce challenge |
| Installation Seal Key | X25519 | Client VPS | Receives re-wrapped DEK from server |

---

## 6. Renewable 14-Day Lease Lifecycle

- Default TTL: **14 days** (`1,209,600` seconds).
- Recommended renew threshold: **7 days** (`50%` of TTL, configurable per license).
- Offline grace period: **24 hours** (`86,400` seconds) after `expires_at` to survive brief ISP/server maintenance (configurable, including `0` for strict leases).
- Renewal flow:
  1. Daemon requests a short-lived challenge nonce (`POST /api/v1/runtime/challenge`).
  2. Daemon signs the challenge + timestamp + `release_id` + `installation_id` with its Ed25519 installation key.
  3. Daemon calls `POST /api/v1/runtime/leases/renew`.
  4. Server verifies signature, license status (`active`), expiration, device limit, and release eligibility (not revoked, not blocked).
  5. Server writes an audit log entry and returns a freshly signed 14-day lease.
- Failure / Revocation behavior:
  - Transient network error before `expires_at + grace`: keep running, retry with capped exponential backoff (1m → 5m → 30m → 6h), emit local systemd journal warning.
  - Explicit `403 LICENSE_REVOKED` or `403 INSTALLATION_REVOKED`: immediately trigger graceful shutdown, stop container, unmount/wipe tmpfs, delete cached lease.
  - Hard expiry past grace period: stop container, unmount/wipe tmpfs, retain persistent user data intact under `/var/lib/encrypt-platform/data/`.

---

## 7. Isolation & Host Safety Guarantees

- Dedicated filesystem root:
  - `/usr/local/bin/encrypt_platform` (runtime binary)
  - `/etc/encrypt-platform/` (configuration, trust bundle, device identity `0700`)
  - `/run/encrypt-platform/` (tmpfs workspace & isolated container socket `0700`)
  - `/var/lib/encrypt-platform/` (leases, artifact cache, persistent app data, isolated containerd/dockerd data-root)
- **Zero interference with existing Docker:**
  - Primary mode runs a dedicated Docker Engine (`dockerd`) or `containerd` process bound strictly to `/run/encrypt-platform/docker.sock` with `--data-root /var/lib/encrypt-platform/dockerd --exec-root /run/encrypt-platform/docker-exec --pidfile /run/encrypt-platform/dockerd.pid --bridge none` or an isolated non-overlapping subnet (`10.219.0.0/24`).
  - Documented fallback mode (if host kernel forbids a second `dockerd`) uses a dedicated Compose project prefix (`encp_<slug>`) and explicitly named networks/volumes while verifying no existing containers or ports collide.
- **No host port conflict:** Refuses to bind `127.0.0.1:18080` if already occupied by another process; never touches ports 80/443 or client services.

---

## 8. Key Architecture Decisions (ADRs)

1. **ADR-001 — Separate Repository & Real Stack:** Control Plane is Laravel + React; CLI and Runtime are static Go binaries. Node.js is used solely for building/previewing the React frontend, never substituted for Laravel or Go.
2. **ADR-002 — End-to-End Sealed DEK Envelopes:** Using X25519 + HKDF-SHA256 + AES-256-GCM ensures Cloudflare Tunnel edge termination cannot expose release DEKs in transit.
3. **ADR-003 — Chunked AES-256-GCM (4 MiB):** Guarantees bounded memory usage on low-RAM hardware (i3/8GB, Celeron/4GB, VPS/6GB) while preventing chunk tampering/truncation.
4. **ADR-004 — 14-Day Signed Leases vs. Continuous Online Callbacks:** Allows the client app to survive temporary network or DietPi reboots while retaining timely revocation control on renewal and heartbeat checks.
5. **ADR-005 — RAM-Backed Code, Disk-Backed Data:** Decrypted code is never committed to persistent disk during normal operation; client uploads, logs, and database data persist safely across restarts and upgrades.
6. **ADR-006 — Honest Security Boundary:** Protects against casual copying, offline piracy, artifact tampering, unauthorized redeployment, and accidental leaks — **not** against a determined root administrator inspecting live memory or container mounts on their own VPS.
7. **ADR-007 — Portable SQL Migrations:** Control Plane uses standard Laravel migrations compatible with SQLite (WAL), MariaDB/MySQL, and PostgreSQL with no vendor-specific proprietary extensions.
8. **ADR-008 — Localhost-Only Ingress:** Runtime binds strictly to `127.0.0.1:18080`, delegating public TLS and domain routing to the client's existing Cloudflare Tunnel.
