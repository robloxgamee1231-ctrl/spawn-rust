#!/bin/sh
set -u
umask 077
mkdir -p /tmp/warp
cd /tmp/warp || exit 1

# Register a fresh free Cloudflare WARP device on each container start.
if [ ! -s wgcf-account.toml ]; then
  for i in 1 2 3; do
    /usr/local/bin/wgcf register --accept-tos > register.log 2>&1 && [ -s wgcf-account.toml ] && break
    sleep 3
  done
fi

/usr/local/bin/wgcf generate --config wgcf-account.toml --profile wgcf-profile.conf > generate.log 2>&1 || true
if [ -s wgcf-profile.conf ]; then
  python3 /app/make_wireproxy_config.py /tmp/warp/wgcf-profile.conf /tmp/warp/wireproxy.conf || true
fi

if [ -s wireproxy.conf ]; then
  /usr/local/bin/wireproxy -c /tmp/warp/wireproxy.conf -i 127.0.0.1:9080 &
  echo "started wireproxy pid $!"
  sleep 3
fi

export UPSTREAM_PROXY="http://127.0.0.1:25345"
exec python /app/server.py
