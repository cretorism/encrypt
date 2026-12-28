# Encrypt Platform — Database Schema (Stage 1)

**Target Engines:** SQLite 3 (WAL mode, recommended on DietPi Celeron 4 GB), MariaDB 10.11+ / MySQL 8.0+, PostgreSQL 15+  
**Authoritative Source in Stage 2:** Laravel Eloquent Migrations (`control-plane/backend/database/migrations/`)  
**SQL Reference:** `control-plane/backend/database/schema.sql`

All primary keys use UUID strings (`CHAR(36)`) so IDs align across Laravel, Go CLI manifests, Go Client Runtime leases, and audit logs without leaking sequential counts. All timestamps are stored in **UTC**.

---

## 1. Entity Relationship Overview

```text
users 1──* audit_logs
projects 1──* releases 1──1 release_keys
projects 1──* licenses
clients  1──* licenses
licenses 1──* installations 1──* leases
installations 1──* deployments
releases 1──* deployments
signing_keys (registry of Ed25519 / X25519 public keys)
challenges (ephemeral single-use nonces)
```

---

## 2. Tables

1. **`users`** — Control plane operators (`role`: `owner|admin|operator|viewer`, Argon2id password hash, Sanctum tokens via `personal_access_tokens`).
2. **`projects`** — Protected Laravel applications (`slug`, `name`, `framework`, `default_php_version`, `default_tmpfs_mb`, `status`).
3. **`clients`** — Customer organizations receiving licenses (`name`, `contact_email`, `company`, `notes`, `status`).
4. **`signing_keys`** — Public key registry (`key_id`, `purpose`: `release_signing|licensing_signing|server_kek`, `algorithm`: `Ed25519|X25519`, `public_key_b64`, `status`: `active|deprecated|revoked`). **Never stores private keys.**
5. **`releases`** — Registered `.secure` builds (`project_id`, `version`, `sequence_number` unique per project, `spec_version`, `manifest_json`, `manifest_signature_b64`, `signing_key_id`, `archive_sha256_hex`, `archive_size_bytes`, `status`: `active|deprecated|revoked`).
6. **`release_keys`** — Sealed DEK envelope per release (`release_id` PK/FK, `server_kek_id`, `ephemeral_pubkey_b64`, `wrapped_dek_b64`, `scheme`). **Never stores plaintext DEKs.**
7. **`licenses`** — Issued entitlements (`project_id`, `client_id`, `label`, `key_prefix` for lookup, `key_hash_sha256` unique, `status`: `active|suspended|revoked|expired`, `expires_at`, `lease_ttl_seconds` default `1209600`, `grace_period_seconds` default `86400`, `max_installations` default `1`, `min_sequence_number` default `1`, `features_json`).
8. **`installations`** — Enrolled client VPS hosts (`license_id`, `hostname`, `os_info`, `arch`, `fingerprint_hash`, `auth_pubkey_ed25519_b64`, `seal_pubkey_x25519_b64`, `runtime_version`, `status`: `active|revoked`, `last_seen_at`, `last_ip`).
9. **`leases`** — Issued 14-day signed leases (`license_id`, `installation_id`, `release_id`, `issued_at`, `renew_after`, `expires_at`, `grace_period_seconds`, `signing_key_id`, `signature_b64`, `status`: `active|superseded|revoked|expired`).
10. **`deployments`** — Latest runtime state per installation (`installation_id`, `release_id`, `state`: `starting|running|degraded|stopping|stopped|revoked`, `listen_addr` default `127.0.0.1:18080`, `uptime_seconds`, `last_heartbeat_at`, `last_error_code`).
11. **`challenges`** — Short-lived single-use nonces (`nonce_b64`, `installation_fingerprint`, `purpose`, `expires_at`, `consumed_at`). Pruned daily by scheduled command.
12. **`audit_logs`** — Append-only security & operational event log (`actor_type`: `user|cli|runtime|system`, `actor_id`, `action`, `resource_type`, `resource_id`, `ip_address`, `metadata_json`, `created_at`). **Must never contain plaintext secrets, DEKs, or raw license keys.**

---

## 3. Indexing & Low-Memory Notes (DietPi / Celeron 4 GB)

- SQLite recommended pragmas in production:
  - `journal_mode = WAL`
  - `synchronous = NORMAL`
  - `busy_timeout = 5000`
  - `foreign_keys = ON`
- Hot indexes:
  - `licenses(key_hash_sha256)` UNIQUE
  - `releases(project_id, sequence_number)` UNIQUE
  - `installations(license_id, status)`
  - `leases(installation_id, status, expires_at)`
  - `challenges(expires_at)`
  - `audit_logs(created_at)`, `audit_logs(resource_type, resource_id)`
- Scheduled cleanup: `php artisan encrypt:prune-challenges` removes expired challenges older than 24 hours.
