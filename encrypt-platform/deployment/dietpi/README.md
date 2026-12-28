# DietPi Deployment Templates (Licensing Server)

Target hardware: **DietPi, Intel Celeron, 4 GB RAM, existing Cloudflare Tunnel**.

## Resource-Safe Profile
- Web server: Caddy or Nginx bound to `127.0.0.1:8080`
- PHP-FPM 8.3: `pm = ondemand`, `pm.max_children = 6`, `pm.process_idle_timeout = 15s`, `memory_limit = 128M`
- Database: SQLite (WAL mode) default, or MariaDB with `innodb_buffer_pool_size = 256M`
- Queue/Cache: `database` driver (no mandatory Redis daemon)
- TLS termination: handled by existing `cloudflared` tunnel (`cloudflared.config.yml.example`)
