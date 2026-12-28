# Isolated Docker / Container Templates

These templates are used by `client-runtime` (Stage 5) inside an **isolated** container runtime socket (`/run/encrypt-platform/docker.sock`) with its own data root (`/var/lib/encrypt-platform/dockerd`) so existing client Docker installations remain completely untouched.

- `Dockerfile.laravel.template` — Lean PHP 8.3-FPM + Nginx image (no baked source code, no baked `.env`).
- `docker-compose.runtime.template.yml` — Read-only `tmpfs` app mount, read-write persistent data mount, bound strictly to `127.0.0.1:18080`.
