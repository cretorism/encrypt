#!/bin/sh
set -eu

# Prepare writable directories inside the fresh empty /tmp and /run tmpfs mounts.
# Runs strictly as the unprivileged container user (default 10001:10001).
mkdir -p \
  /run/nginx \
  /run/php-fpm \
  /tmp/nginx/client_body \
  /tmp/nginx/proxy \
  /tmp/nginx/fastcgi \
  /tmp/nginx/uwsgi \
  /tmp/nginx/scgi \
  /tmp/php-sessions

# Exec supervisord directly as PID 1 so SIGTERM/SIGINT propagate cleanly.
exec /usr/bin/supervisord -c /etc/encrypt-runtime/supervisord.conf
