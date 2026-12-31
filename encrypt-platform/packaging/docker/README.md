# Isolated Docker / Container Templates

These templates are used by `client-runtime` inside an **isolated** Docker + containerd runtime (`/run/encrypt-platform/docker.sock`, `/var/lib/encrypt-platform/dockerd`, `/run/encrypt-platform/containerd.sock`, `/var/lib/encrypt-platform/containerd`) so existing client Docker and containerd installations remain completely untouched.

- `Dockerfile.laravel.template` — Runnable non-root (`10001:10001`) PHP 8.3-FPM + Nginx + Supervisor image (no baked source code, no baked `.env`).
- `runtime/` — Unprivileged `entrypoint.sh`, `supervisord.conf`, `nginx.conf` (IPv4 port `8080`, temp dirs under `/tmp`), `php-fpm.conf`, `www.conf` (`127.0.0.1:9000`), and `php.ini`.
- `docker-compose.runtime.template.yml` — Read-only `tmpfs` app mount, read-write persistent data mount, `restart: "no"`, `cap_drop: [ALL]`, `no-new-privileges:true`, bound strictly to `127.0.0.1:18080`.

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
