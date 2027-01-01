# Isolated Docker / Container Templates

These templates are used by `client-runtime` inside an **isolated** Docker + containerd runtime (`/run/encrypt-platform/docker.sock`, `/var/lib/encrypt-platform/dockerd`, `/run/encrypt-platform/containerd.sock`, `/var/lib/encrypt-platform/containerd`) so existing client Docker and containerd installations remain completely untouched.

- `Dockerfile.laravel.template` — Lean non-root (`10001:10001`) PHP 8.3-FPM + Nginx + Supervisor image (no baked source code, no baked `.env`). Build-time `*-dev` packages are installed under a virtual `.build-deps` group and removed with `apk del --no-network .build-deps` while keeping runtime shared libraries.
- `runtime/` — Unprivileged `entrypoint.sh` (validates PHP-FPM + tmpfs budget env overrides and writes runtime configs to `/run/encrypt-runtime/` for `read_only: true` rootfs compatibility), `supervisord.conf`, `nginx.conf` (IPv4 port `8080` executing **only** `/index.php` via PHP-FPM and returning `404` for all other `.php` paths, plus internal loopback-only `127.0.0.1:8081/healthz`), `php-fpm.conf`, `www.conf` (`127.0.0.1:9000`), `php.ini`, and `health/runtime-health.php`.
- `docker-compose.runtime.template.yml` — Reference copy matching the authoritative Compose generator (`WriteIsolatedCompose` in `client-runtime/internal/runtime/manager.go`): read-only `tmpfs` app mount, reduced container-local tmpfs ceilings (`152m` total), read-write persistent data mount, `restart: "no"`, `cap_drop: [ALL]`, `no-new-privileges:true`, bound strictly to canonical IPv4 loopback (`127.0.0.1:18080`).

## Application-Independent Runtime Healthcheck
- `Dockerfile.laravel.template` and generated Compose files probe `http://127.0.0.1:8081/healthz`, which is bound strictly to container loopback (never exposed to the host or Cloudflare Tunnel).
- Nginx forwards `/healthz` to PHP-FPM executing `/etc/encrypt-runtime/health/runtime-health.php` (outside `/var/www/app`).
- If Nginx is up but PHP-FPM is stopped or hung, `/healthz` fails with `502`, so Docker marks the container unhealthy without depending on any Laravel `/up` route.
- Optional application-level checks remain available via `encrypt_platform status --slug <slug> --health-path /up`.

## Nginx Front-Controller-Only PHP Execution
- On port `8080`, only the exact `/index.php` location forwards to PHP-FPM (`SCRIPT_FILENAME $realpath_root/index.php`, `SCRIPT_NAME /index.php`).
- All other `.php` paths — including `/uploads/*.php`, `/storage/*.php`, uppercase `.PHP`, and `PATH_INFO` suffixes (e.g., `/storage/a.php/info`) — match `location ~* \.php(/|$)` and return `404`.
- Laravel routing continues via `try_files $uri $uri/ /index.php?$query_string;`.
- Hidden-file denials (dotfiles except `/.well-known`) and the internal loopback-only `127.0.0.1:8081/healthz` handler remain intact.

## PHP-FPM & Container Memory Budget (Including All Tmpfs Ceilings)
Formula enforced identically by `config.ValidatePHPMemoryBudget` (Go) and `runtime/entrypoint.sh` (container startup):

```text
php_fpm_max_children * php_memory_limit_mb + php_opcache_mb + 80 MB overhead + total_tmpfs_mb <= container_memory_mb
```

Defaults for a `768m` container (suitable for multiple deployments on a 6 GB RAM VPS):
- `ENCRYPT_PHP_FPM_MAX_CHILDREN=3`
- `ENCRYPT_PHP_MEMORY_LIMIT_MB=128`
- `ENCRYPT_PHP_OPCACHE_MB=64`
- Runtime overhead reserve: `80 MB` (Nginx + Supervisor + PHP-FPM master)
- Container-local tmpfs ceilings (`ENCRYPT_CONTAINER_TMPFS_TOTAL_MB=152`):
  - `/tmp`: `48m` (`tmpfs_tmp_mb`)
  - `/run`: `8m` (`tmpfs_run_mb`)
  - `/var/www/app/bootstrap/cache`: `16m` (`tmpfs_bootstrap_cache_mb`)
  - `/var/www/app/storage/framework/cache`: `32m` (`tmpfs_framework_cache_mb`)
  - `/var/www/app/storage/framework/sessions`: `16m` (`tmpfs_framework_sessions_mb`)
  - `/var/www/app/storage/framework/views`: `32m` (`tmpfs_framework_views_mb`)
- Total planned budget: `3 * 128 + 64 + 80 + 152 = 680 MB` (`88 MB` headroom inside `768m`).

> **Important caveat:** PHP's `memory_limit` is a per-script userland allocation limit, **not** a strict OS process-memory cap. Real container RSS depends on workload, native extensions, shared memory, kernel accounting, and live tmpfs occupancy.

Example scale-up for a heavier deployment:
- `container_memory_mb: 1024`, `php_fpm_max_children: 4`, `php_memory_limit_mb: 128`, `php_opcache_mb: 64`, default `152m` tmpfs (`4 * 128 + 64 + 80 + 152 = 808 MB <= 1024 MB`).
- `container_memory_mb: 1792`, `php_fpm_max_children: 8`, `php_memory_limit_mb: 160`, `php_opcache_mb: 96`, default `152m` tmpfs (`8 * 160 + 96 + 80 + 152 = 1608 MB <= 1792 MB`).

## Required PHP Extensions & Compatibility Detection
Extensions included in the base image: `bcmath`, `ctype`, `curl`, `dom`, `fileinfo`, `gd`, `intl`, `json`, `mbstring`, `opcache`, `openssl`, `pdo`, `pdo_mysql`, `pdo_sqlite`, `session`, `sodium`, `tokenizer`, `xml`, `zip`.

To verify installed extensions on a built runtime image against the isolated daemon:

```bash
sudo DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock run --rm --entrypoint php \
  encrypt-platform/php-runtime:8.3-v1 -m
```

When packaging an application, compare its `composer.json` `require` (`ext-*`) constraints (and `composer check-platform-reqs` on the developer/CI host) against the extension list above. Missing extensions (e.g., `ext-redis`, `ext-imagick`, `ext-pgsql`) must be added explicitly to `Dockerfile.laravel.template` (with runtime libs kept and `-dev` headers removed via `.build-deps`) before deploying that application.

## Building the Trusted Base Image with `"bridge": "none"`
The isolated daemon keeps `"bridge": "none"` so it never creates or reuses `docker0`. Plain `docker build` uses Engine's default builder, which fails with `network bridge not found`.

Instead, `deployment/ubuntu/install-isolated-runtime.sh --apply --build-image` creates a uniquely named **temporary** Buildx `docker-container` builder pinned to `unix:///run/encrypt-platform/docker.sock` (sanitized `env -i`, no `--use`) with `--driver-opt network=host` and `--buildkitd-flags '--allow-insecure-entitlement network.host'`, runs `buildx build --allow network.host --network host --load`, and removes the builder on both success and failure while preserving the original build exit code. If builder removal fails transiently, the builder name is retained so `rollback()` retries removal before stopping `encrypt-platform-dockerd.service`.

- Host networking and `network.host` entitlement are restricted strictly to building this trusted, source-free PHP/Nginx base image (`Dockerfile.laravel.template`).
- Deployed Laravel application containers **never** receive `network_mode: host`, `network.host`, or BuildKit entitlements; they run on user-defined Compose bridge networks bound solely to `127.0.0.1:<port>`.
- No permanent or global privileged builder is left behind (the cached `moby/buildkit` image may remain inside `/var/lib/encrypt-platform/dockerd`).

Manual equivalent (strictly isolated env & socket; always remove the builder afterward):

```bash
BUILDER="encp-rtbuild-manual"
sudo env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/run/encrypt-platform/docker-config \
  DOCKER_CONFIG=/run/encrypt-platform/docker-config \
  DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock buildx create \
    --name "$BUILDER" \
    --driver docker-container \
    --driver-opt network=host \
    --buildkitd-flags '--allow-insecure-entitlement network.host' \
    unix:///run/encrypt-platform/docker.sock

sudo env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/run/encrypt-platform/docker-config \
  DOCKER_CONFIG=/run/encrypt-platform/docker-config \
  DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock buildx build \
    --builder "$BUILDER" \
    --progress=plain \
    --allow network.host \
    --network host \
    --load \
    -f packaging/docker/Dockerfile.laravel.template \
    -t encrypt-platform/php-runtime:8.3-v1 \
    packaging/docker

sudo env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/run/encrypt-platform/docker-config \
  DOCKER_CONFIG=/run/encrypt-platform/docker-config \
  DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock buildx rm --force "$BUILDER"
```
