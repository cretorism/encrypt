# Encrypt Platform — Licensing & Control Plane API Specification (v1)

**Base URL:** `https://<licensing-domain>/api/v1`  
**Content Type:** `application/json`  
**Machine-readable contract:** `docs/openapi.yaml`

---

## 1. API Audiences & Authentication

| Surface | Prefix | Caller | Authentication |
| --- | --- | --- | --- |
| **Public Trust** | `/api/v1/public/*` | CLI & Client Runtime | Unauthenticated (signed response) |
| **Admin Control Plane** | `/api/v1/admin/*` | React Dashboard | Laravel Sanctum session cookie (SPA) or Bearer token |
| **Developer CLI** | `/api/v1/dev/*` | `encrypt` CLI | Scoped Sanctum Bearer token (`release:publish`, `project:read`) |
| **Client Runtime** | `/api/v1/runtime/*` | `encrypt_platform` daemon | Ed25519 challenge-response signature + License key on activation |

Standard headers:
- `Accept: application/json`
- `Content-Type: application/json`
- `X-Request-Id: <uuid>` (echoed by server for tracing)
- `X-Encrypt-Platform-Client: <cli|runtime>/<semver>`

Standard error envelope:
```json
{
  "error": {
    "code": "LICENSE_REVOKED",
    "message": "This license has been revoked by the administrator.",
    "request_id": "550e8400-e29b-41d4-a716-446655440000",
    "details": {}
  }
}
```

---

## 2. Public Trust Endpoint

### `GET /api/v1/public/trust-bundle`
Returns active and upcoming public keys so CLI and Runtime can pin and rotate trust safely:
- `licensing_signing_keys[]` (Ed25519 public keys that sign leases)
- `release_signing_keys[]` (Ed25519 public keys permitted to sign `.secure` manifests, with `status: active|deprecated|revoked`)
- `server_keks[]` (active X25519 public key used by `encrypt` CLI to wrap DEKs)
- Signed with the primary active licensing Ed25519 key (`ENCRYPT-PLATFORM-TRUST-V1\x00 || SHA-256(bundle_jcs)`).

> **Trust enrollment requirement:** Verifying a trust bundle using a public key carried *inside the same untrusted bundle* does NOT establish authenticity. Production runtimes must pass `--pin-fingerprint <sha256:...>` or `--pin-key <base64>` obtained through an independent channel. Unpinned trust-on-first-use requires explicit `--dev-insecure-tofu` (development only).

---

## 3. Admin Control Plane Endpoints (`/api/v1/admin/*`)

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/auth/login` | Admin sign-in (Sanctum session / token) |
| `POST` | `/auth/logout` | Sign out / revoke token |
| `GET` | `/auth/me` | Current admin user & permissions |
| `GET` | `/dashboard/summary` | Aggregate counts (active licenses, deployments, expiring leases, recent audits) |
| `GET/POST` | `/projects` | List / create protected application projects |
| `GET/PATCH/DELETE` | `/projects/{project}` | Inspect / update / archive project |
| `GET/POST` | `/clients` | List / create customer organizations |
| `GET/PATCH` | `/clients/{client}` | Inspect / update customer |
| `GET/POST` | `/projects/{project}/releases` | List / create release metadata |
| `POST` | `/releases/{release}/revoke` | Mark release revoked (blocks new leases) |
| `GET/POST` | `/licenses` | List / issue licenses (returns plaintext license key **once** on create) |
| `GET/PATCH` | `/licenses/{license}` | View / update TTL, grace period, max installations, min sequence |
| `POST` | `/licenses/{license}/suspend` | Temporarily suspend license |
| `POST` | `/licenses/{license}/activate` | Re-enable suspended license |
| `POST` | `/licenses/{license}/revoke` | Permanently revoke license |
| `GET` | `/installations` | List registered client VPS installations |
| `POST` | `/installations/{installation}/revoke` | Revoke single installation keypair |
| `GET` | `/deployments` | View runtime deployments & last heartbeat |
| `GET` | `/leases` | View issued/active/expired leases |
| `GET` | `/signing-keys` | View public signing keys & KEK metadata (never private keys) |
| `POST` | `/signing-keys` | Register a developer Ed25519 public key |
| `POST` | `/signing-keys/{key}/revoke` | Revoke a signing key |
| `GET` | `/audit-logs` | Paginated, filterable immutable audit trail |

---

## 4. Developer CLI Endpoints (`/api/v1/dev/*`)

- `GET /dev/projects` — List projects accessible to the CLI token.
- `GET /dev/projects/{slug}/next-sequence` — Fetch next monotonic `sequence_number` for a release.
- `GET /dev/server-kek` — Fetch active Server X25519 KEK ID & public key.
- `POST /dev/releases` — Register a built `.secure` release manifest and sealed DEK envelope (`server_kek_id`, `ephemeral_pubkey_b64`, `wrapped_dek_b64`). The server **never** receives the plaintext DEK or the `.secure` archive.

---

## 5. Client Runtime Endpoints (`/api/v1/runtime/*`)

### 5.1 `POST /api/v1/runtime/challenge`
Issues a single-use, short-lived cryptographic nonce (valid 120 seconds) to prevent replay attacks.

Request:
```json
{
  "installation_fingerprint": "sha256:...",
  "purpose": "activate"
}
```
Response:
```json
{
  "challenge_id": "uuid",
  "nonce_b64": "...",
  "expires_at": "2026-12-28T12:02:00Z",
  "server_time": "2026-12-28T12:00:00Z"
}
```

### 5.2 `POST /api/v1/runtime/activate`
First-time registration of a client VPS installation for a license + release.

Request:
```json
{
  "license_key": "ENC-XXXX-XXXX-XXXX-XXXX",
  "challenge_id": "uuid",
  "nonce_b64": "...",
  "installation": {
    "hostname": "client-vps-01",
    "os": "ubuntu-24.04",
    "arch": "amd64",
    "auth_pubkey_ed25519_b64": "...",
    "seal_pubkey_x25519_b64": "...",
    "runtime_version": "0.1.0",
    "signature_b64": "..."
  },
  "release": {
    "project_id": "uuid",
    "release_id": "uuid",
    "sequence_number": 4,
    "archive_sha256_hex": "<64-char lowercase hex>",
    "ciphertext_sha256_hex": "<optional 64-char lowercase hex computed on disk>"
  }
}
```
Server verifies:
1. Challenge exists, matches `installation_fingerprint`, matches `purpose`, is unexpired, and is unused (consumed atomically).
2. Ed25519 signature over `"ENCRYPT-PLATFORM-CHALLENGE-V1\x00" || challenge_id || nonce_b64 || release_id || project_id`.
3. License key hash matches an `active`, non-expired license for `project_id`.
4. `sequence_number >= license.min_sequence_number`, release status is `active`, `archive_sha256_hex` matches the registered release digest (and `ciphertext_sha256_hex` matches if present in both request and registered manifest).
5. Installation count `< license.max_installations` (or existing active matching installation).
6. Unwraps release DEK in memory using Server X25519 KEK, immediately re-seals DEK to `installation.seal_pubkey_x25519_b64` with lease AAD, zeros plaintext DEK.
7. Issues signed 14-day lease JSON.

Response: `200 OK`
```json
{
  "installation_id": "uuid",
  "lease": {
    "lease_id": "uuid",
    "license_id": "uuid",
    "project_id": "uuid",
    "release_id": "uuid",
    "installation_id": "uuid",
    "issued_at": "2026-12-28T12:00:05Z",
    "renew_after": "2027-01-04T12:00:05Z",
    "expires_at": "2027-01-11T12:00:05Z",
    "grace_period_seconds": 86400,
    "max_instances": 1,
    "features": ["standard"],
    "envelope": {
      "scheme": "X25519-HKDF-SHA256-AES-256-GCM",
      "ephemeral_pubkey_b64": "...",
      "wrapped_dek_b64": "..."
    },
    "signing_key_id": "lic-ed25519-2026-01"
  },
  "signature_b64": "...",
  "server_time": "2026-12-28T12:00:05Z"
}
```

### 5.3 `POST /api/v1/runtime/leases/renew`
Renews an existing 14-day lease using the installation's Ed25519 identity signature (no plaintext license key required after activation). Requires the same `release.archive_sha256_hex` (and optional `release.ciphertext_sha256_hex`) verification and fingerprint-bound `renew` challenge. Returns the same signed lease structure with fresh `issued_at`, `renew_after`, `expires_at`, and re-sealed DEK envelope.

### 5.4 `POST /api/v1/runtime/heartbeat`
Lightweight check-in (e.g., every 6 hours) sending canonical signed deployment status (`starting|running|degraded|stopping|stopped`, `release_id`, `uptime_seconds`, `listen_addr`, `error_code`). The runtime signs `ENCRYPT-PLATFORM-HEARTBEAT-V1\x00 || SHA-256(jcs(payload))` where `payload` contains all 9 fields (`challenge_id`, `error_code`, `installation_id`, `listen_addr`, `nonce_b64`, `project_id`, `release_id`, `state`, `uptime_seconds`). Empty `error_code` serializes as `""` and omitted `listen_addr` defaults to `"127.0.0.1:18080"`. Returns `{ "action": "continue|stop_revoke", "server_time": "..." }`.

---

## 6. Canonical Error Codes

| HTTP | Code | Meaning |
| --- | --- | --- |
| `400` | `INVALID_REQUEST` | Malformed JSON or failed validation |
| `401` | `AUTH_FAILED` | Missing/invalid Sanctum token or Ed25519 signature |
| `401` | `CHALLENGE_EXPIRED` | Nonce missing, expired, or already consumed |
| `403` | `LICENSE_INVALID` | License key not found or wrong project |
| `403` | `LICENSE_SUSPENDED` | Temporarily disabled by admin |
| `403` | `LICENSE_REVOKED` | Permanently revoked — runtime MUST stop & wipe tmpfs |
| `403` | `LICENSE_EXPIRED` | Past license end date |
| `403` | `INSTALLATION_REVOKED` | Device revoked — runtime MUST stop & wipe tmpfs |
| `403` | `INSTALLATION_LIMIT_REACHED` | Max active VPS installations reached |
| `403` | `RELEASE_REVOKED` | Artifact release revoked |
| `403` | `RELEASE_DOWNGRADE_BLOCKED` | `sequence_number < min_sequence_number` |
| `403` | `ARTIFACT_DIGEST_MISMATCH` | Submitted `archive_sha256_hex` or `ciphertext_sha256_hex` does not match registered release |
| `404` | `NOT_FOUND` | Resource does not exist |
| `409` | `RELEASE_ALREADY_EXISTS` | Duplicate `release_id` or `sequence_number` |
| `429` | `RATE_LIMITED` | Too many requests |
| `500` | `KEY_CUSTODY_ERROR` | Server failed to unwrap/re-seal envelope (no key leaked) |
