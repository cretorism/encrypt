# Control Plane Backend (Laravel 11+)

**Status:** Stage 2 Implemented (needs local PHP 8.3 + Composer verification on Ubuntu)

## Stack
- PHP 8.3+ (`ext-sodium`, `ext-openssl`, `ext-json`, `pdo_sqlite`/`pdo_mysql`)
- Laravel 11+ & Laravel Sanctum 4+
- Database: SQLite (WAL mode) default for DietPi Celeron 4 GB; MariaDB/MySQL/PostgreSQL supported via portable migrations

## Implemented Modules
- **Migrations (`database/migrations/`):** 5 portable migration files covering `users`, `personal_access_tokens`, `sessions`, `cache`, `jobs`, `projects`, `clients`, `signing_keys`, `releases`, `release_keys`, `licenses`, `installations`, `leases`, `deployments`, `challenges`, `audit_logs`.
- **Models (`app/Models/`):** 12 UUID-keyed Eloquent models (`ReleaseKey` hides envelope ciphertext; `License` hides key hash; `AuditLog` enforces append-only immutability).
- **Crypto & Licensing Services (`app/Services/`):**
  - `CanonicalJson` — deterministic JSON encoding for signing
  - `CryptoEnvelopeService` — domain-separated `Ed25519` + `X25519-HKDF-SHA256-AES-256-GCM` envelopes with `sodium_memzero`
  - `LicenseKeyService` — ~130-bit CSPRNG license keys with SHA-256 hashing and constant-time checks
  - `LeaseService` — re-wraps DEKs per installation and signs 14-day renewable leases
  - `TrustBundleService` — signed `/api/v1/public/trust-bundle`
  - `AuditLogger` — redacted append-only security event logger
- **API Controllers (`app/Http/Controllers/Api/V1/`):** Public trust bundle, Admin auth/RBAC/CRUD/revocations/audits, Developer CLI release publish with manifest signature verification, Client Runtime challenge-response activate/renew/heartbeat.
- **Artisan Commands (`app/Console/Commands/`):** `encrypt:create-admin`, `encrypt:keygen`, `encrypt:prune-challenges`.
- **Tests (`tests/`):** Unit (`CryptoEnvelopeServiceTest`) + Feature (`AdminApiTest`, `RuntimeLicensingTest`).

## Local Setup & Verification (Ubuntu)

```bash
cd control-plane/backend
composer install
cp .env.example .env
php artisan key:generate
touch database/database.sqlite   # if using SQLite
php artisan migrate
php artisan encrypt:keygen --dir=./storage/keys-dev
php artisan encrypt:create-admin
php artisan test
php artisan serve --host=127.0.0.1 --port=8000
```

> Copy the printed `ENCRYPT_SERVER_KEK_*` and `ENCRYPT_LICENSING_*` values into `.env`. Never commit `.env` or generated key files.
