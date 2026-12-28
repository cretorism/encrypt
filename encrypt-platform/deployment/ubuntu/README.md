# Ubuntu Client VPS Deployment Templates

Target hardware: **Ubuntu 22.04/24.04 LTS, 6 GB RAM, ~3 TB storage**.
Existing client services and existing Docker daemon MUST remain untouched.

## Cloudflare Tunnel on Client VPS
Route the client's public domain to `http://127.0.0.1:18080` in the client's existing `cloudflared` ingress config.

## Key Paths
- Binary: `/usr/local/bin/encrypt_platform`
- Primary runtime config: `/etc/encrypt-platform/config.json` (`0600`, written by `encrypt_platform install`; template: `config.json.example`)
- Optional systemd env overrides: `/etc/encrypt-platform/overrides.env` (`0600`, template: `env.runtime.example`)
- Trust bundle & identity keys: `/etc/encrypt-platform/trust.json`, `/etc/encrypt-platform/identity/` (`0700`)
- Volatile RAM tmpfs & isolated socket: `/run/encrypt-platform/` (`0700`)
- Persistent data, leases & isolated Docker root: `/var/lib/encrypt-platform/`
