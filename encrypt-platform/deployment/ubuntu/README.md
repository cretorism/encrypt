# Ubuntu Client VPS Deployment Templates

Target hardware: **Ubuntu 22.04/24.04 LTS, 6 GB RAM, ~3 TB storage**.
Existing client services and existing Docker daemon MUST remain untouched.

## Cloudflare Tunnel on Client VPS
Route the client's public domain to `http://127.0.0.1:18080` in the client's existing `cloudflared` ingress config.

## Key Paths
- Binary: `/usr/local/bin/encrypt_platform`
- Config & identity keys: `/etc/encrypt-platform/` (`0700`)
- Volatile RAM tmpfs & isolated socket: `/run/encrypt-platform/` (`0700`)
- Persistent data, leases & isolated Docker root: `/var/lib/encrypt-platform/`
