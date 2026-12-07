#!/bin/bash
# Generate throwaway self-signed TLS certificates for the local test targets (never commit the keys).
cd "$(dirname "$0")"; mkdir -p certs
for n in modern legacy; do
  [ -f certs/$n.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/$n.key -out certs/$n.crt -days 30 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
done
