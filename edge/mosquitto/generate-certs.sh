#!/usr/bin/env bash
set -euo pipefail

# Generate a local root CA and server certificate for the lab Mosquitto broker.
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cert_dir="${CERT_DIR:-$script_dir/certs}"
broker_ip="${BROKER_IP:-192.168.50.10}"

mkdir -p "$cert_dir"
cd "$cert_dir"

openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
  -subj "/C=MA/ST=Rabat/L=Rabat/O=ISMAGI-Lab/OU=SmartCare-CA/CN=SmartCare-Root-CA" \
  -out ca.crt

openssl genrsa -out server.key 2048
openssl req -new -key server.key \
  -subj "/C=MA/ST=Rabat/L=Rabat/O=ISMAGI-Lab/OU=IoT-Edge/CN=${broker_ip}" \
  -out server.csr

ext_file="$(mktemp)"
trap 'rm -f "$ext_file" server.csr' EXIT
cat > "$ext_file" <<EOF
subjectAltName = IP:${broker_ip},IP:127.0.0.1,DNS:iot-edge.local
extendedKeyUsage = serverAuth
EOF

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile "$ext_file"

# eclipse-mosquitto:2.0 drops privileges to UID/GID 1883 before reading server.key.
chmod 0644 ca.crt server.crt
chmod 0600 ca.key server.key
if [[ $EUID -eq 0 ]]; then
  chown 1883:1883 server.key
fi

openssl x509 -in server.crt -noout -subject -issuer -dates -ext subjectAltName
