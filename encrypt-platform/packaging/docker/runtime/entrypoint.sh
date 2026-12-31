#!/bin/sh
set -eu

# Validate positive integer env override within explicit bounds.
validate_int() {
  name="$1"
  val="$2"
  min="$3"
  max="$4"
  case "$val" in
    ''|*[!0-9]*)
      echo "entrypoint error: $name must be a positive integer (got '$val')" >&2
      exit 1
      ;;
  esac
  if [ "$val" -lt "$min" ] || [ "$val" -gt "$max" ]; then
    echo "entrypoint error: $name must be between $min and $max (got '$val')" >&2
    exit 1
  fi
}

MAX_CHILDREN="${ENCRYPT_PHP_FPM_MAX_CHILDREN:-4}"
PHP_MEMORY_LIMIT_MB="${ENCRYPT_PHP_MEMORY_LIMIT_MB:-128}"
PHP_OPCACHE_MB="${ENCRYPT_PHP_OPCACHE_MB:-64}"

validate_int "ENCRYPT_PHP_FPM_MAX_CHILDREN" "$MAX_CHILDREN" 1 64
validate_int "ENCRYPT_PHP_MEMORY_LIMIT_MB" "$PHP_MEMORY_LIMIT_MB" 32 1024
validate_int "ENCRYPT_PHP_OPCACHE_MB" "$PHP_OPCACHE_MB" 16 512

# Clamp dynamic pool child counts safely relative to MAX_CHILDREN.
START_SERVERS=2
if [ "$MAX_CHILDREN" -lt 2 ]; then
  START_SERVERS=1
fi
MIN_SPARE=1
MAX_SPARE=2
if [ "$MAX_SPARE" -gt "$MAX_CHILDREN" ]; then
  MAX_SPARE="$MAX_CHILDREN"
fi

# Prepare writable directories inside the fresh empty /tmp and /run tmpfs mounts.
# Runs strictly as the unprivileged container user (default 10001:10001).
mkdir -p \
  /run/nginx \
  /run/php-fpm \
  /run/encrypt-runtime/php-conf.d \
  /tmp/nginx/client_body \
  /tmp/nginx/proxy \
  /tmp/nginx/fastcgi \
  /tmp/nginx/uwsgi \
  /tmp/nginx/scgi \
  /tmp/php-sessions

cat > /run/encrypt-runtime/www.conf <<EOF
; Generated at container start from validated environment overrides.
[www]
listen = 127.0.0.1:9000
listen.allowed_clients = 127.0.0.1

pm = dynamic
pm.max_children = ${MAX_CHILDREN}
pm.start_servers = ${START_SERVERS}
pm.min_spare_servers = ${MIN_SPARE}
pm.max_spare_servers = ${MAX_SPARE}
pm.max_requests = 500

clear_env = no
catch_workers_output = yes
decorate_workers_output = no
security.limit_extensions = .php
EOF

cat > /run/encrypt-runtime/php-fpm.conf <<EOF
[global]
pid = /run/php-fpm/php-fpm.pid
error_log = /dev/stderr
log_level = warning
daemonize = no
emergency_restart_threshold = 10
emergency_restart_interval = 1m
process_control_timeout = 10s

include=/run/encrypt-runtime/www.conf
EOF

cat > /run/encrypt-runtime/php-conf.d/99-encrypt-runtime-overrides.ini <<EOF
; Generated at container start from validated environment overrides.
memory_limit = ${PHP_MEMORY_LIMIT_MB}M
opcache.memory_consumption = ${PHP_OPCACHE_MB}
EOF

cat > /run/encrypt-runtime/supervisord.conf <<EOF
[supervisord]
nodaemon=true
logfile=/dev/null
logfile_maxbytes=0
pidfile=/run/supervisord.pid
silent=false

[program:php-fpm]
command=/usr/local/sbin/php-fpm --nodaemonize --fpm-config /run/encrypt-runtime/php-fpm.conf
priority=10
autostart=true
autorestart=true
startsecs=2
startretries=3
stopwaitsecs=15
stopsignal=QUIT
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0

[program:nginx]
command=/usr/sbin/nginx -c /etc/encrypt-runtime/nginx.conf -g "daemon off;"
priority=20
autostart=true
autorestart=true
startsecs=2
startretries=3
stopwaitsecs=15
stopsignal=QUIT
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0
EOF

export PHP_INI_SCAN_DIR="/usr/local/etc/php/conf.d:/run/encrypt-runtime/php-conf.d"

# Exec supervisord directly as PID 1 so SIGTERM/SIGINT propagate cleanly.
exec /usr/bin/supervisord -c /run/encrypt-runtime/supervisord.conf
