#!/bin/sh
# Panel HTTPS certificate (REQ-AUTH-002, REQ-OPS-001).
# Uses data/certs/_panel when present; otherwise writes a persistent self-signed cert.
set -eu

CERT_DIR="${PANEL_TLS_DIR:-/data/certs/_panel}"
RUN_DIR="/etc/nginx/panel"
mkdir -p "$CERT_DIR" "$RUN_DIR"

if [ ! -f "$CERT_DIR/fullchain.pem" ] || [ ! -f "$CERT_DIR/privkey.pem" ]; then
  san="DNS:localhost,IP:127.0.0.1"
  hosts="${PANEL_TLS_HOSTS:-}"
  oldifs=$IFS
  IFS=,
  for raw in $hosts; do
    IFS=$oldifs
    h=$(printf '%s' "$raw" | tr -d '[:space:]')
    [ -n "$h" ] || continue
    case "$h" in
      *:*) san="$san,IP:$h" ;;
      *[!0-9.]*) san="$san,DNS:$h" ;;
      *) san="$san,IP:$h" ;;
    esac
    IFS=,
  done
  IFS=$oldifs
  openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
    -keyout "$CERT_DIR/privkey.pem" \
    -out "$CERT_DIR/fullchain.pem" \
    -subj "/CN=nsp-panel" \
    -addext "subjectAltName=$san"
  echo "nsp: panel self-signed certificate written to $CERT_DIR" >&2
fi

cp "$CERT_DIR/fullchain.pem" "$RUN_DIR/fullchain.pem"
cp "$CERT_DIR/privkey.pem" "$RUN_DIR/privkey.pem"
chmod 644 "$RUN_DIR/fullchain.pem"
chmod 600 "$RUN_DIR/privkey.pem"
chmod 600 "$CERT_DIR/privkey.pem" 2>/dev/null || true

exec nginx -g 'daemon off;'
