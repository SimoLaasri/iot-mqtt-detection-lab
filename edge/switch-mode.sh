#!/usr/bin/env bash
set -euo pipefail

mode="${1:-}"
base_dir="${BASE_DIR:-/opt/smartcare}"

if [[ "$mode" != "vulnerable" && "$mode" != "secure" ]]; then
  echo "Usage: sudo $0 [vulnerable|secure]" >&2
  exit 1
fi

if [[ "$mode" == "vulnerable" ]]; then
  cp "$base_dir/mosquitto/mosquitto-vulnerable.conf" "$base_dir/mosquitto/active.conf"
else
  chown 1883:1883 "$base_dir/mosquitto/certs/server.key" "$base_dir/mosquitto/acl.conf" "$base_dir/mosquitto/passwd"
  chmod 0600 "$base_dir/mosquitto/certs/server.key" "$base_dir/mosquitto/acl.conf" "$base_dir/mosquitto/passwd"
  cp "$base_dir/mosquitto/mosquitto-secure.conf" "$base_dir/mosquitto/active.conf"
fi

echo "SECURITY_MODE=$mode" > "$base_dir/simulators/mode.env"

cd "$base_dir"
docker compose restart mosquitto
sleep 2
systemctl restart smartcare-sensors.service

echo "Active broker mode: $mode"
ss -tlnp | grep -E '1883|8883|1880' || true
