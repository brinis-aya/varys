#!/bin/sh
# Create a self-signed certificate on first start if none was provided.
# To use your own certificate, mount it as /etc/nginx/certs/server.crt and server.key.
set -e
CERT_DIR=/etc/nginx/certs
mkdir -p "$CERT_DIR"
if [ ! -s "$CERT_DIR/server.crt" ] || [ ! -s "$CERT_DIR/server.key" ]; then
  echo "SentinelProof: generating a self-signed certificate for ${SERVER_NAME:-localhost}"
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -subj "/CN=${SERVER_NAME:-localhost}/O=SentinelProof" \
    -addext "subjectAltName=DNS:${SERVER_NAME:-localhost},DNS:localhost,IP:127.0.0.1" \
    -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.crt" >/dev/null 2>&1
  chmod 600 "$CERT_DIR/server.key"
fi
