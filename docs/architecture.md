# Architecture and packet mirroring

The lab runs on three virtual machines attached to an isolated VMware Host-Only segment (`VMnet1`, `192.168.50.0/24`). The edge node hosts the MQTT broker, automation controller, and simulated sensors; the SOC node observes mirrored packets passively without routing or inline blocking.

| Node | Addresses | Services |
| --- | --- | --- |
| **Edge VM** (Ubuntu 24.04) | `192.168.50.10/24` (`ens34`), `10.10.10.1/24` (`veth-edge`) | Mosquitto 2.0 (`:1883` / `:8883`), Node-RED (`:1880`), `iptables TEE` |
| **`iot_ns` namespace** (on Edge VM) | `10.10.10.101`–`10.10.10.104/24` (`veth-iot`) | Four threaded Python MQTT clients (`smartcare_sensors.py`) + `tc netem` |
| **Test VM** (Kali Linux) | `192.168.50.130/24` (or `.99/24`) | Controlled test traffic (S1–S4) and packet captures |
| **SOC VM** (Ubuntu 24.04) | `192.168.50.30/24` (`ens34`, `promisc on`, `ip_forward=0`) | Suricata 7, Python window detector (`:9105`), Prometheus, Loki, Promtail, Grafana (`:3000`) |

## Sensor namespace and wireless link emulation

Running four simulator threads against `127.0.0.1` would hide sensor traffic from network interfaces and assign every device the same source IP. To avoid running four extra VMs, `edge/setup-edge.sh` creates a Linux network namespace (`iot_ns`) linked to the root namespace by a `veth` pair (`veth-iot` <-> `veth-edge`) and binds each MQTT client to its own address (`10.10.10.101` through `10.10.10.104`).

On `veth-iot`, `tc qdisc netem` adds `15ms ± 5ms` normal delay and `0.8%` random loss. This introduces realistic TCP retransmission jitter into the 5-second feature windows without modeling physical 802.11 RF contention or management frames.

## Software SPAN with `iptables -j TEE`

On desktop hypervisors, setting a guest NIC to promiscuous mode does not guarantee that the virtual switch forwards unicast frames exchanged between other ports, and traffic crossing the internal `veth-edge` interface never touches `VMnet1` at all.

To make packet delivery deterministic, the edge VM clones packets in the `mangle` table toward `192.168.50.30`:

```bash
iptables -t mangle -A PREROUTING -i veth-edge -j TEE --gateway 192.168.50.30
iptables -t mangle -A POSTROUTING -o veth-edge -j TEE --gateway 192.168.50.30

iptables -t mangle -A PREROUTING -i ens34 -s 192.168.50.30 -j RETURN
iptables -t mangle -A PREROUTING -i ens34 -s 192.168.50.1 -j RETURN
iptables -t mangle -A PREROUTING -i ens34 -j TEE --gateway 192.168.50.30
```

Two implementation details matter here:

1. **Explicit `RETURN` rules instead of multiple `! -s` negations:** `iptables` rejects two `-s` options in one rule (`multiple -s flags not allowed`). Early `RETURN` rules cleanly exclude management traffic from the Windows host (`192.168.50.1`) and prevent mirroring traffic from the SOC VM (`192.168.50.30`) back to itself.
2. **Duplicate external frames when `VMnet1` also delivers promiscuous traffic:** `TEE` rewrites the cloned frame's Layer-2 destination MAC to `192.168.50.30` while preserving original IP headers. When VMware's Host-Only switch *also* delivers `192.168.50.130 <-> 192.168.50.10` frames directly to the promiscuous `ens34` NIC on `VM 3`, Suricata sees both the switch frame and the `TEE` clone ~200 µs apart (visible in [`logs/suricata-fast.sample.log`](../logs/suricata-fast.sample.log)). Setting `MIRROR_EXTERNAL_IFACE=false` in `/usr/local/sbin/smartcare-net-up.sh` restricts `TEE` to `veth-edge` on hypervisors where external Host-Only traffic is already visible.

On the SOC VM, `smartcare-soc-nic.sh` sets `net.ipv4.ip_forward=0` so cloned packets addressed to `192.168.50.10` are never routed back onto `VMnet1`, and disables GRO/LRO/TSO/GSO via `ethtool -K` so Suricata and Scapy inspect uncoalesced wire-sized segments.

## Telemetry and alert pipeline

1. **Suricata 7** reads `ens34` via `af-packet`, evaluates [`soc/suricata/local-iot-mqtt.rules`](../soc/suricata/local-iot-mqtt.rules), and writes structured records to `/var/log/suricata/eve.json` plus one-line summaries to `fast.log`.
2. **Promtail** tails `eve.json`, drops noisy `stats`, `flow`, and `netflow` records in its pipeline stage, and pushes alert/anomaly JSON lines to **Loki** (`:3100`), together with `/var/log/smartcare-ml/ml-alerts.jsonl`.
3. **Python window detector (`live_detector.py`)** aggregates packets touching `192.168.50.10` (excluding SSH `:22` and Node-RED HTTP `:1880`) every `5.0` seconds, computes the 7-feature vector, updates **Prometheus** gauges on `:9105/metrics` (scraped every `2s`), and writes JSONL alert entries whenever an anomaly fires.
4. **Grafana (`:3000`)** auto-provisions both datasources and loads [`smartcare-soc.json`](../soc/grafana/dashboards/smartcare-soc.json).
