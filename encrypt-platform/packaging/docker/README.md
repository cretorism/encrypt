# Isolated Docker / Container Templates

These templates are used by `client-runtime` inside an **isolated** Docker + containerd runtime (`/run/encrypt-platform/docker.sock`, `/var/lib/encrypt-platform/dockerd`, `/run/encrypt-platform/containerd.sock`, `/var/lib/encrypt-platform/containerd`) so existing client Docker and containerd installations remain completely untouched.

- `Dockerfile.laravel.template` — Lean non-root (`10001:10001`) PHP 8.3-FPM + Nginx + Supervisor image (no baked source code, no baked `.env`). Build-time `*-dev` packages are installed under a virtual `.build-deps` group and removed with `apk del --no-network .build-deps` while keeping runtime shared libraries.
- `runtime/` — Unprivileged `entrypoint.sh` (validates PHP-FPM env overrides and writes runtime configs to `/run/encrypt-runtime/` for `read_only: true` rootfs compatibility), `supervisord.conf`, `nginx.conf` (IPv4 port `8080` for app traffic + internal loopback-only `127.0.0.1:8081/healthz` for runtime health), `php-fpm.conf`, `www.conf` (`127.0.0.1:9000`), `php.ini`, and `health/runtime-health.php`.
- `docker-compose.runtime.template.yml` — Reference copy matching the authoritative Compose generator (`WriteIsolatedCompose` in `client-runtime/internal/runtime/manager.go`): read-only `tmpfs` app mount, read-write persistent data mount, `restart: "no"`, `cap_drop: [ALL]`, `no-new-privileges:true`, bound strictly to canonical IPv4 loopback (`127.0.0.1:18080`).

## Application-Independent Runtime Healthcheck
- `Dockerfile.laravel.template` and generated Compose files probe `http://127.0.0.1:8081/healthz`, which is bound strictly to container loopback (never exposed to the host or Cloudflare Tunnel).
- Nginx forwards `/healthz` to PHP-FPM executing `/etc/encrypt-runtime/health/runtime-health.php` (outside `/var/www/app`).
- If Nginx is up but PHP-FPM is stopped or hung, `/healthz` fails with `502`, so Docker marks the container unhealthy without depending on any Laravel `/up` route.
- Optional application-level checks remain available via `encrypt_platform status --slug <slug> --health-path /up`.

## PHP-FPM Memory Defaults & Safe Scaling
Formula enforced by `config.ValidatePHPMemoryBudget`:

```text
php_fpm_max_children * php_memory_limit_mb + php_opcache_mb + 80 MB overhead <= container_memory_mb
```

Defaults for a `768m` container (suitable for multiple deployments on a 6 GB RAM VPS):
- `ENCRYPT_PHP_FPM_MAX_CHILDREN=4`
- `ENCRYPT_PHP_MEMORY_LIMIT_MB=128`
- `ENCRYPT_PHP_OPCACHE_MB=64`
- Worst-case: `4 * 128 + 64 + 80 = 656 MB` (`112 MB` headroom inside `768m`).

Example scale-up for a heavier single deployment:
- `container_memory_mb: 1536`, `php_fpm_max_children: 8`, `php_memory_limit_mb: 160`, `php_opcache_mb: 96` (`8 * 160 + 96 + 80 = 1456 MB <= 1536 MB`).

## Required PHP Extensions & Compatibility Detection
Extensions included in the base image: `bcmath`, `ctype`, `curl`, `dom`, `fileinfo`, `gd`, `intl`, `json`, `mbstring`, `opcache`, `openssl`, `pdo`, `pdo_mysql`, `pdo_sqlite`, `session`, `sodium`, `tokenizer`, `xml`, `zip`.

To verify installed extensions on a built runtime image against the isolated daemon:

```bash
sudo DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock run --rm --entrypoint php \
  encrypt-platform/php-runtime:8.3-v1 -m
```

When packaging an application, compare its `composer.json` `require` (`ext-*`) constraints (and `composer check-platform-reqs` on the developer/CI host) against the extension list above. Missing extensions (e.g., `ext-redis`, `ext-imagick`, `ext-pgsql`) must be added explicitly to `Dockerfile.laravel.template` (with runtime libs kept and `-dev` headers removed via `.build-deps`) before deploying that application.

Build against the isolated daemon only (context must be `packaging/docker/`):

```bash
sudo env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/run/encrypt-platform/docker-config \
  DOCKER_CONFIG=/run/encrypt-platform/docker-config \
  DOCKER_HOST=unix:///run/encrypt-platform/docker.sock \
  docker --host unix:///run/encrypt-platform/docker.sock build \
    -f packaging/docker/Dockerfile.laravel.template \
    -t encrypt-platform/php-runtime:8.3-v1 \
    packaging/docker
```
