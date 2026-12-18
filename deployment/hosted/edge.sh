#!/bin/sh
set -eu
SECURESPHERE_INGRESS_SECRET=$(cat /run/secrets/ingress)
case "$SECURESPHERE_INGRESS_SECRET" in
  ''|*[!A-Za-z0-9_-]*) echo 'Invalid ingress credential file' >&2; exit 1 ;;
esac
if [ "${#SECURESPHERE_INGRESS_SECRET}" -lt 43 ] || [ "${#SECURESPHERE_INGRESS_SECRET}" -gt 128 ]; then
  echo 'Invalid ingress credential length' >&2
  exit 1
fi
export SECURESPHERE_INGRESS_SECRET
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
