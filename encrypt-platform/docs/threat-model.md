# Encrypt Platform — Threat Model (Phase 1)

**Status:** Stage 1 — Security Architecture  
**Version:** 1.0.0-draft

---

## 1. Security Objectives

1. **Confidentiality at Rest:** A `.secure` artifact copied off the server, intercepted in transit, or leaked from backups cannot be extracted without an authorized lease and unwrapped DEK.
2. **Integrity & Authenticity:** Modified, truncated, reordered, or forged `.secure` files are rejected before decryption or container launch.
3. **Release Uniqueness:** Compromising one release's DEK does not expose any other release or project.
4. **License & Instance Enforcement:** Artifacts run only on authorized installations within active lease validity, max instance count, and release allow-lists.
5. **Revocation & Expiry:** Revoked or expired licenses stop serving traffic cleanly once notified or after the bounded lease + grace period expires.
6. **Host Safety:** Installing or stopping `encrypt_platform` must never disrupt or expose existing client services or Docker containers.
7. **Non-Disclosure of Secrets:** Source code, `.env` secrets, and release DEKs are never committed to the repository, exposed in Cloudflare logs, or printed in runtime logs.

---

## 2. Explicit Non-Goals (Honest Limits)

Encrypt Platform **does not and cannot** claim to prevent:

- **Hostile VPS root administrator memory inspection:** A root user controlling the host kernel can dump PHP-FPM/container memory, inspect mounted `tmpfs` paths, attach `ptrace`/eBPF probes, or capture the decrypted DEK while the app is executing.
- **Compromised client kernel / hypervisor snapshot:** A hosting provider or root attacker snapshotting live VM RAM can extract running code.
- **Intentional code exfiltration from an authorized running app:** Once PHP code executes inside the authorized environment, a hostile root user can read files inside that container namespace.
- **Availability attacks (DDoS) at the client network edge:** Mitigated by Cloudflare Tunnel/WAF, not by `encrypt_platform`.

Mitigations against casual extraction still provide strong commercial friction: no plaintext source on persistent disk, read-only container mount, no SSH-exposed source archive, ephemeral memory zeroing, signed leases, and clear audit trails.

---

## 3. Assets & Trust Boundaries

| Asset | Location | Sensitivity |
| --- | --- | --- |
| Release DEK | Encrypted in `.secure` & DB (sealed envelope); plaintext only briefly in memory | Critical |
| Server X25519 KEK Private Key | DietPi root-only credential file (`0400`) | Critical |
| Licensing Ed25519 Private Key | DietPi root-only credential file (`0400`) | Critical |
| Release Ed25519 Signing Private Key | Developer workstation (protected keystore/passphrase) | Critical |
| Installation Ed25519 / X25519 Private Keys | Client VPS `/etc/encrypt-platform/identity/` (`0400`) | High |
| Control Plane Admin Tokens | Browser memory / HttpOnly session cookie (Sanctum SPA) | High |
| Client Persistent Data & `.env` | Client VPS `/var/lib/encrypt-platform/data/<slug>/` | High |
| Audit Logs | Control Plane database (append-only policy) | Medium |

Trust Boundaries:
1. **TB1:** Developer workstation ↔ Cloudflare edge ↔ DietPi Control Plane.
2. **TB2:** Client VPS `encrypt_platform` ↔ Cloudflare edge ↔ DietPi Control Plane.
3. **TB3:** Client VPS host OS (`root`) ↔ `encrypt_platform` tmpfs & isolated container.
4. **TB4:** Public internet ↔ Cloudflare Tunnel ↔ `127.0.0.1:18080` Laravel app.

---

## 4. Threats & Mitigations Matrix

| ID | Threat | Vector | Mitigation | Residual Risk |
| --- | --- | --- | --- | --- |
| T1 | **Casual `.secure` copying** | Client copies `.secure` file to unauthorized VPS | Payload encrypted with per-release AES-256-GCM DEK; runtime requires valid license & server-issued lease bound to installation keys | Low |
| T2 | **Artifact tampering / bit-flip / injection** | Attacker modifies manifest or ciphertext bytes | Ed25519 signature over RFC 8785 JCS manifest + GCM auth tag per 4 MiB chunk with chunk index & total chunks in AAD | Very Low |
| T3 | **Chunk reordering / truncation** | Attacker drops or swaps encrypted chunks | Deterministic nonce (`prefix \|\| uint32(index)`) + AAD containing `release_id`, `chunk_index`, `total_chunks`, `is_final` | Very Low |
| T4 | **Downgrade / rollback attack** | Attacker substitutes an older vulnerable signed `.secure` release | Manifest carries monotonic `release_version` + `created_at`; server tracks `min_allowed_release_id` per license and refuses older leases | Low |
| T5 | **TLS termination exposure at Cloudflare** | Proxy terminates HTTPS between CLI/VPS and DietPi | Double-protected transport: DEKs are end-to-end sealed using X25519 + HKDF-SHA256 + AES-256-GCM so TLS edge never sees plaintext DEKs | Very Low |
| T6 | **Replay of lease / activation response** | Attacker captures a valid lease JSON and replays it on another host | Activation/renewal requires signing a fresh server challenge nonce; DEK envelope is sealed to the specific installation's X25519 public key and bound to `lease_id` | Very Low |
| T7 | **License key sharing across VPSs** | Customer uses one license key on multiple machines | Each activation registers a unique installation keypair; server enforces `max_installations` & `max_active_instances` and logs device fingerprints | Low |
| T8 | **Clock rollback to extend 14-day lease** | Client sets VPS clock backward to stay inside lease TTL | Runtime persists monotonic high-water timestamp in state file and validates server `Date` header on contact; detects backward jumps exceeding 5 minutes and triggers re-verification | Medium (root can edit state) |
| T9 | **Secret leakage in `.secure` archive** | Developer accidentally packages `.env`, `.git`, or SSH keys | CLI enforces strict default deny-list (`.env*`, `.git`, `*.pem`, `*.key`, `storage/logs/*`, `storage/app/*`, `node_modules`) and aborts unless explicitly overridden | Low |
| T10 | **Persistent plaintext code left after shutdown** | VPS stops unexpectedly or license is revoked | Decrypted code lives strictly in RAM-backed `tmpfs`; graceful stop unmounts and zeros workspace; crash reboot clears RAM automatically | Very Low |
| T11 | **Privilege escalation from Laravel app container** | Compromised web app attempts to read runtime keys or host Docker | Container runs non-root where possible, mounts app `:ro`, has NO access to `/etc/encrypt-platform`, `/run/encrypt-platform/docker.sock`, or installation private keys | Low |
| T12 | **Disruption of existing client Docker/services** | Installer alters global Docker daemon or binds `0.0.0.0:80` | Dedicated container socket/data-root; binds exclusively to `127.0.0.1:18080`; pre-flight checks abort on port or path collision | Very Low |
| T13 | **Control Plane database leak** | Attacker dumps DietPi DB | DB stores only `wrapped_dek` sealed under Server X25519 KEK (not stored in DB), password hashes (Argon2id/bcrypt), and SHA-256 hashes of API/license tokens | Low |
| T14 | **Brute-force / abuse of licensing API** | Automated guessing of license keys or nonce floods | High-entropy license keys (`>= 128 bits` random base32), strict Laravel rate limits (`throttle`), hashed storage, IP/device audit logging | Low |
| T15 | **Root attacker dumps live memory or tmpfs** | Malicious VPS administrator attaches debugger or reads `/run` | **Accepted residual risk (explicitly out of scope).** Minimized via tmpfs `0700`, read-only mounts, fast memory zeroing of DEK, and contractual licensing | **High (Accepted)** |

---

## 5. Cryptographic Key Compromise Playbooks

1. **Developer Release Signing Key compromised:**
   - Rotate keypair, mark old `signing_key_id` as `revoked` in Control Plane `signing_keys`, publish updated trust bundle. Future runtime starts reject artifacts signed by the revoked key.
2. **Server Licensing Ed25519 Key compromised:**
   - Rotate keypair using dual-key overlap in `trust.json` (`active` + `next`), invalidate existing leases, reissue new key on next heartbeat/renewal.
3. **Server X25519 KEK compromised (plus DB leak):**
   - Treat all wrapped release DEKs as exposed; rotate KEK, rebuild and re-encrypt affected releases with fresh DEKs, issue updated `.secure` artifacts.
4. **Single Client Installation Key compromised:**
   - Revoke that `installation_id` in Control Plane dashboard; runtime receives `403 INSTALLATION_REVOKED` and wipes tmpfs; legitimate client re-enrolls with a new keypair.

---

## 6. Hardening Checklist (For Stages 2–5)

- Use constant-time comparisons (`hash_equals` / `subtle.ConstantTimeCompare`) for token hashes and signatures.
- Never log raw `Authorization` headers, license keys, wrapped/unwrapped DEKs, or `.env` contents.
- Enforce `Content-Type: application/json`, strict request body size limits (e.g., 64 KiB on runtime endpoints), and JSON schema validation.
- Store password/token hashes with Argon2id (PHP `PASSWORD_ARGON2ID`) or SHA-256 for high-entropy random API tokens.
- Keep `APP_DEBUG=false` and strict CORS origin matching in Control Plane production config.
- Use `go test -race` and memory zeroing (`clear(dek)`) in Go CLI and Client Runtime.
- Run Control Plane systemd services with `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`.
