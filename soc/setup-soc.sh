#!/usr/bin/env bash
set -euo pipefail

# Provision the Ubuntu 24.04 passive SOC VM (192.168.50.30):
# - Promiscuous capture NIC with hardware offload disabled and IP forwarding off
# - Suricata 7 running custom MQTT rules (SID 1000001-1000007)
# - Python Isolation Forest + physical Z-score service exporting Prometheus metrics (:9105)
# - Prometheus, Loki, Promtail, and Grafana (:3000)

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo bash setup-soc.sh" >&2
  exit 1
fi

src_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
base_dir="${BASE_DIR:-/opt/smartcare-soc}"
broker_ip="${BROKER_IP:-192.168.50.10}"

iot_iface=$(ip -o -4 addr show | awk '/192\.168\.50\./ {print $2; exit}')
if [[ -z "${iot_iface:-}" ]]; then
  echo "No interface found on 192.168.50.0/24. Assign the Host-Only address (e.g. 192.168.50.30/24) first." >&2
  exit 1
fi
echo "Using SPAN capture interface: $iot_iface"

apt-get -o DPkg::Lock::Timeout=180 update -y
apt-get -o DPkg::Lock::Timeout=180 install -y software-properties-common
add-apt-repository -y universe || true
apt-get -o DPkg::Lock::Timeout=180 update -y
apt-get -o DPkg::Lock::Timeout=180 install -y suricata docker.io docker-compose-v2 \
  python3-venv python3-pip ethtool tcpdump jq curl

systemctl enable --now docker

mkdir -p "$base_dir" /var/log/smartcare-ml /var/log/suricata
cp -r "$src_dir/"* "$base_dir/"
mkdir -p "$base_dir/loki/data" "$base_dir/grafana/data"

# Match container UIDs: Loki runs as 10001, Grafana runs as 472.
chown -R 10001:10001 "$base_dir/loki/data"
chown -R 472:472 "$base_dir/grafana/data"
chmod 0750 "$base_dir/loki/data" "$base_dir/grafana/data"
chmod 0755 /var/log/smartcare-ml
install -m 0644 /dev/null /var/log/smartcare-ml/ml-alerts.jsonl

cat > /usr/local/sbin/smartcare-soc-nic.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
sysctl -w net.ipv4.ip_forward=0 >/dev/null
ip link set "${iot_iface}" promisc on
ethtool -K "${iot_iface}" gro off lro off tso off gso off rx off tx off 2>/dev/null || true
EOF
chmod 0755 /usr/local/sbin/smartcare-soc-nic.sh
/usr/local/sbin/smartcare-soc-nic.sh

cat > /etc/systemd/system/smartcare-soc-nic.service <<EOF
[Unit]
Description=Configure promiscuous SPAN capture interface
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/smartcare-soc-nic.sh

[Install]
WantedBy=multi-user.target
EOF

python3 -m venv "$base_dir/venv"
"$base_dir/venv/bin/pip" install --upgrade pip
"$base_dir/venv/bin/pip" install -r "$base_dir/ml-engine/requirements.txt"
"$base_dir/venv/bin/python" "$base_dir/ml-engine/train_and_evaluate.py"

install -d -m 0755 /var/lib/suricata/rules
install -m 0644 "$base_dir/suricata/local-iot-mqtt.rules" /var/lib/suricata/rules/local-iot-mqtt.rules

systemctl stop suricata || true
systemctl disable suricata || true

cat > /etc/systemd/system/smartcare-suricata.service <<EOF
[Unit]
Description=Suricata NIDS on SPAN interface (${iot_iface})
After=smartcare-soc-nic.service

[Service]
Type=simple
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -i ${iot_iface} -S /var/lib/suricata/rules/local-iot-mqtt.rules -k none -l /var/log/suricata
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/smartcare-ml-detector.service <<EOF
[Unit]
Description=SmartCare Isolation Forest anomaly detector
After=smartcare-soc-nic.service

[Service]
Type=simple
Environment=IOT_IFACE=${iot_iface}
Environment=BROKER_IP=${broker_ip}
Environment=WINDOW_SEC=5.0
Environment=ALERT_LOG=/var/log/smartcare-ml/ml-alerts.jsonl
ExecStart=${base_dir}/venv/bin/python ${base_dir}/ml-engine/live_detector.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cd "$base_dir"
docker compose up -d

systemctl daemon-reload
systemctl enable --now smartcare-soc-nic.service
systemctl enable --now smartcare-suricata.service
systemctl enable --now smartcare-ml-detector.service

echo "SOC stack running (Grafana :3000, Prometheus :9090, ML exporter :9105)."
