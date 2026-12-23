#!/usr/bin/env bash
set -euo pipefail

# Provision the Ubuntu 24.04 edge VM (192.168.50.10):
# - Mosquitto + Node-RED containers
# - iot_ns network namespace (10.10.10.101-104) with tc netem link jitter/loss
# - iptables TEE packet mirroring toward the passive SOC sensor (192.168.50.30)

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo bash setup-edge.sh" >&2
  exit 1
fi

src_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
base_dir="${BASE_DIR:-/opt/smartcare}"
soc_ip="${SOC_IP:-192.168.50.30}"
broker_ip="${BROKER_IP:-192.168.50.10}"
hub_password="${HUB_MQTT_PASSWORD:-Hub#Secure2026}"

apt-get update -y
apt-get install -y docker.io docker-compose-v2 mosquitto-clients mosquitto \
  python3-venv python3-pip iproute2 iptables openssl tcpdump ethtool curl \
  "linux-modules-extra-$(uname -r)" || apt-get install -y docker.io docker-compose-v2 \
  mosquitto-clients mosquitto python3-venv python3-pip iproute2 iptables openssl tcpdump ethtool curl

# Stop the host package daemon so only the container binds 1883/8883.
systemctl stop mosquitto || true
systemctl disable mosquitto || true
systemctl enable --now docker

mkdir -p "$base_dir"
cp -r "$src_dir/"* "$base_dir/"
mkdir -p "$base_dir/mosquitto/data" "$base_dir/mosquitto/log" "$base_dir/mosquitto/certs"

chmod +x "$base_dir/mosquitto/generate-certs.sh" "$base_dir/switch-mode.sh"
BROKER_IP="$broker_ip" CERT_DIR="$base_dir/mosquitto/certs" bash "$base_dir/mosquitto/generate-certs.sh"

# Lab-only accounts for isolated Host-Only testing.
# 'admin' intentionally uses a weak password to exercise CONNACK failure detection in S2.
pass_file="$base_dir/mosquitto/passwd"
rm -f "$pass_file"
install -m 0600 /dev/null "$pass_file"
mosquitto_passwd -b "$pass_file" motion01 "${MOTION_MQTT_PASSWORD:-Mot#2026}"
mosquitto_passwd -b "$pass_file" door01 "${DOOR_MQTT_PASSWORD:-Door#2026}"
mosquitto_passwd -b "$pass_file" smoke01 "${SMOKE_MQTT_PASSWORD:-Smoke#2026}"
mosquitto_passwd -b "$pass_file" vitals01 "${VITALS_MQTT_PASSWORD:-Vital#2026}"
mosquitto_passwd -b "$pass_file" nodered_hub "$hub_password"
mosquitto_passwd -b "$pass_file" admin "${WEAK_ADMIN_PASSWORD:-admin123}"

cat > "$base_dir/node-red/flows_cred.json" <<EOF
{
  "mqtt_broker_local": {
    "user": "nodered_hub",
    "password": "${hub_password}"
  }
}
EOF

# Match container UIDs: eclipse-mosquitto runs as 1883, node-red runs as 1000.
chown 1883:1883 "$pass_file" "$base_dir/mosquitto/acl.conf" "$base_dir/mosquitto/certs/server.key"
chmod 0600 "$pass_file" "$base_dir/mosquitto/acl.conf" "$base_dir/mosquitto/certs/server.key"
chown -R 1883:1883 "$base_dir/mosquitto/data" "$base_dir/mosquitto/log"
chmod 0750 "$base_dir/mosquitto/data" "$base_dir/mosquitto/log"
chown -R 1000:1000 "$base_dir/node-red"
chmod 0600 "$base_dir/node-red/flows_cred.json"

cp "$base_dir/mosquitto/mosquitto-vulnerable.conf" "$base_dir/mosquitto/active.conf"
echo "SECURITY_MODE=vulnerable" > "$base_dir/simulators/mode.env"

python3 -m venv "$base_dir/venv"
"$base_dir/venv/bin/pip" install --upgrade pip "paho-mqtt>=2.1,<3.0"

cat > /usr/local/sbin/smartcare-net-up.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail

soc_ip="${soc_ip}"
mirror_external="\${MIRROR_EXTERNAL_IFACE:-true}"
iot_iface=\$(ip -o -4 addr show | awk '/192\.168\.50\./ {print \$2; exit}')

ip netns del iot_ns 2>/dev/null || true
ip link del veth-edge 2>/dev/null || true

ip netns add iot_ns
ip link add veth-edge type veth peer name veth-iot
ip link set veth-iot netns iot_ns

ip addr add 10.10.10.1/24 dev veth-edge
ip link set veth-edge up

ip netns exec iot_ns ip link set lo up
for host in 101 102 103 104; do
  ip netns exec iot_ns ip addr add "10.10.10.\${host}/24" dev veth-iot
done
ip netns exec iot_ns ip link set veth-iot up
ip netns exec iot_ns ip route add default via 10.10.10.1

modprobe sch_netem 2>/dev/null || true
modprobe xt_TEE 2>/dev/null || true
ip netns exec iot_ns tc qdisc add dev veth-iot root netem delay 15ms 5ms distribution normal loss 0.8% 2>/dev/null || true

sysctl -w net.ipv4.ip_forward=1 >/dev/null

iptables -t mangle -F
iptables -t mangle -A PREROUTING -i veth-edge -j TEE --gateway "\$soc_ip" || true
iptables -t mangle -A POSTROUTING -o veth-edge -j TEE --gateway "\$soc_ip" || true

# Note: if the hypervisor Host-Only switch already delivers external unicast frames
# to a promiscuous SOC NIC, keeping MIRROR_EXTERNAL_IFACE=true will deliver a second
# copy ~200 us later. Set MIRROR_EXTERNAL_IFACE=false to mirror only iot_ns traffic.
if [[ "\$mirror_external" == "true" && -n "\${iot_iface:-}" ]]; then
  iptables -t mangle -A PREROUTING -i "\$iot_iface" -s "\$soc_ip" -j RETURN
  iptables -t mangle -A PREROUTING -i "\$iot_iface" -s 192.168.50.1 -j RETURN
  iptables -t mangle -A PREROUTING -i "\$iot_iface" -j TEE --gateway "\$soc_ip" || true

  iptables -t mangle -A POSTROUTING -o "\$iot_iface" -d "\$soc_ip" -j RETURN
  iptables -t mangle -A POSTROUTING -o "\$iot_iface" -d 192.168.50.1 -j RETURN
  iptables -t mangle -A POSTROUTING -o "\$iot_iface" -j TEE --gateway "\$soc_ip" || true
fi
EOF
chmod 0755 /usr/local/sbin/smartcare-net-up.sh

ip_bin="$(command -v ip)"

cat > /etc/systemd/system/smartcare-netns.service <<EOF
[Unit]
Description=SmartCare IoT network namespace and SPAN mirroring
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/smartcare-net-up.sh

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/smartcare-sensors.service <<EOF
[Unit]
Description=SmartCare multi-sensor MQTT simulator
After=smartcare-netns.service docker.service
Requires=smartcare-netns.service

[Service]
Type=simple
EnvironmentFile=${base_dir}/simulators/mode.env
Environment=BROKER_HOST=${broker_ip}
Environment=CA_CERT=${base_dir}/mosquitto/certs/ca.crt
Environment=USE_BIND_IPS=true
ExecStart=${ip_bin} netns exec iot_ns ${base_dir}/venv/bin/python ${base_dir}/simulators/smartcare_sensors.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cd "$base_dir"
docker compose up -d

systemctl daemon-reload
systemctl enable --now smartcare-netns.service
sleep 2
systemctl enable --now smartcare-sensors.service

echo "Edge node provisioned at ${broker_ip} (Node-RED :1880, MQTT :1883)."
echo "Switch to TLS 1.3 + ACL mode with: sudo ${base_dir}/switch-mode.sh secure"
