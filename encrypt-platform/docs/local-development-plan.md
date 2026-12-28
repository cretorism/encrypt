# Local Development Plan & Environment Report

## 1. AI Studio Environment Capabilities (Verified)

Detected during Stage 1 inspection:

| Tool | Status in AI Studio | Impact |
| --- | --- | --- |
| `node` (`v22.24.0`) / `npm` (`10.9.9`) | **Available** | React frontend dev, TypeScript checks, Vite builds |
| `git` (`2.34.1`), `make` (`4.3`), `curl` (`7.88.1`) | **Available** | Repo management, scripting |
| `openssl` (`3.0.22`) | **Available** | Local cryptographic sanity checks |
| `python3` (`3.11.2`), `tar` (`GNU tar 1.34`) | **Available** | Schema checks, archive export (`.tar.gz`) |
| `php` / `composer` | **Not installed** | Laravel backend code will be written cleanly and validated locally on Ubuntu |
| `go` | **Not installed** | Go CLI & Client Runtime will be written cleanly and compiled/tested locally on Ubuntu |
| `docker` / `podman` / `containerd` | **Not installed** | Container templates & runtime isolation must be tested on Ubuntu VPS/VM |
| `sqlite3` / `mysql` / `psql` | **Not installed** | Database migrations & schema must be executed locally on Ubuntu |
| `zip` | **Not installed** | Export uses `tar.gz` or Python `zipfile` script (`scripts/export-zip.sh`) |

AI Studio serves purely as the **authoring workspace and React frontend preview host**. It is NOT a substitute for PHP/Laravel or Go compilation.

---

## 2. Ubuntu Development Machine Setup (Intel Core i3, 8 GB RAM)

Install once on Ubuntu 22.04 / 24.04 LTS:

```bash
# Base tooling
sudo apt update && sudo apt install -y \
  git curl unzip zip make ca-certificates sqlite3 \
  php8.3 php8.3-cli php8.3-fpm php8.3-sqlite3 php8.3-mysql \
  php8.3-mbstring php8.3-xml php8.3-curl php8.3-zip php8.3-sodium

# Composer
curl -sS https://getcomposer.org/installer | php
sudo mv composer.phar /usr/local/bin/composer

# Go 1.22+ (check latest 1.22/1.23 patch release)
# Download from https://go.dev/dl/ and extract to /usr/local/go
export PATH="/usr/local/go/bin:$PATH"

# Node.js 22 LTS (via nvm or NodeSource)
node -v && npm -v
```

Verify all tools:
```bash
php -v && composer -V && go version && node -v && sqlite3 --version
```

---

## 3. Staged Execution Roadmap

| Stage | Scope | Local Verification |
| --- | --- | --- |
| **Stage 1 (Done)** | Architecture, threat model, `.secure` v1 spec, API spec, DB schema, shared interfaces, repo scaffold | Schema JSON syntax check + review |
| **Stage 2 (Next)** | Laravel backend (`control-plane/backend`): migrations, models, Sanctum auth, crypto envelope service, admin/dev/runtime APIs, audit logs | `composer install`, `php artisan migrate`, `php artisan test` |
| **Stage 3** | React frontend (`control-plane/frontend`): login, dashboard summary, projects, clients, licenses, releases, installations, signing keys, audit logs (real API) | `npm run build` + live API test vs Laravel |
| **Stage 4** | Go developer CLI (`encrypt-cli`): Laravel detection, exclusion checks, tar.zst packaging, AES-256-GCM chunked encryption, X25519 envelope, Ed25519 signing, `verify`, `publish` | `go test -race ./...`, `go build -o bin/encrypt ./cmd/encrypt` |
| **Stage 5** | Go client runtime (`client-runtime`): `install`, identity keygen, trust pin, challenge-response activate, 14-day lease renew, tmpfs decrypt, isolated Docker launch on `127.0.0.1:18080`, heartbeat, stop/wipe | `go test -race ./...`, Ubuntu VM integration test |
| **Stage 6** | End-to-end integration: build sample Laravel app → `encrypt` → register → `encrypt_platform open` → verify `127.0.0.1:18080` → test revoke/expiry/tamper rejection | Full automated script in `tests/` |
| **Stage 7** | Export clean ZIP & DietPi/Ubuntu deployment checklists | `bash scripts/export-zip.sh` on Ubuntu or Python fallback |

---

## 4. Target Resource Verification Checklist

- **Dev machine (i3, 8 GB):** Run `encrypt` on a realistic Laravel project and confirm peak RSS < 128 MB and clean `.secure` output.
- **DietPi server (Celeron, 4 GB):** Confirm idle PHP-FPM + Caddy + SQLite/MariaDB RSS < 350 MB behind existing `cloudflared`.
- **Client VPS (Ubuntu, 6 GB, 3 TB):** Confirm existing `docker ps`, ports, and systemd services are completely unchanged before and after `encrypt_platform install` and `open`.
