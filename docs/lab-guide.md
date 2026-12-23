# Rebuild and verification guide

Run this lab only on an isolated Host-Only virtual network (`192.168.50.0/24`). The baseline mode (`edge/mosquitto/mosquitto-vulnerable.conf`) intentionally exposes plaintext MQTT with anonymous access and demo credentials (`admin:admin123`) so detection rules can be exercised safely.

## 1. Prepare the three VMs

Create a Host-Only virtual network (`192.168.50.0/24`) with host adapter `192.168.50.1` and attach a secondary NIC (`ens34` / `eth1`) on each VM alongside a temporary NAT NIC used only during package installation:

| VM | OS | Specs used | Host-Only IP |
| --- | --- | --- | --- |
| Edge gateway | Ubuntu Server 24.04 LTS | 2 vCPU, 3 GB RAM | `192.168.50.10/24` |
| SOC sensor | Ubuntu Server 24.04 LTS | 2 vCPU, 5 GB RAM | `192.168.50.30/24` |
| Test host | Kali Linux | 2 vCPU, 4 GB RAM | `192.168.50.130/24` |

Apply static Netplan addresses on the two Ubuntu VMs before running the provisioning scripts; both scripts auto-detect the interface carrying `192.168.50.x`.

## 2. Provision the edge gateway (`192.168.50.10`)

Copy `edge/` to the gateway VM and run:

```bash
sudo bash edge/setup-edge.sh
```

Verify the namespace, packet-mirroring counters, and open ports:

```bash
sudo ip netns exec iot_ns ip -br addr
sudo iptables -t mangle -L -v -n
ss -tlnp | grep -E '1883|1880'
```

`PREROUTING` and `POSTROUTING` counters on `veth-edge` should increment every second as the four simulated sensors publish telemetry (compare with [`logs/iptables-mangle.sample.txt`](../logs/iptables-mangle.sample.txt)). Open `http://192.168.50.10:1880` for the Node-RED flows (`R1`–`R4`) and `http://192.168.50.10:1880/smartcare` for the live home-status page.

## 3. Provision the SOC sensor (`192.168.50.30`)

Copy `soc/` to the SOC VM and run:

```bash
sudo bash soc/setup-soc.sh
```

Confirm mirrored packets reach the sensor NIC and all services are active:

```bash
sudo tcpdump -ni ens34 'tcp port 1883' -c 10
sudo systemctl status smartcare-suricata smartcare-ml-detector --no-pager
sudo docker ps
```

Open `http://192.168.50.30:3000` (default lab login `admin` / `SmartCare2026`, configurable via `GF_SECURITY_ADMIN_PASSWORD`). In nominal baseline operation, the risk score stays around `0.18`–`0.30`, packet rate hovers around `3.5`–`4.5 pkt/s`, kitchen temperature stays near `22.6 C`, and the Suricata alert panel remains empty.

## 4. Controlled verification checks

From the isolated test VM (`192.168.50.130`), verify each detection path against `192.168.50.10`:

- **S1 (Wildcard subscription):** subscribe to `#` on `192.168.50.10:1883` using `mosquitto_sub`. Check `/var/log/suricata/fast.log` on `VM 3` for `SID 1000003` (external plaintext client) and `SID 1000002` (`SUBSCRIBE #`).
- **S2 (Repeated authentication failures):** trigger at least six rejected logins (`CONNACK 0x05`) within 10 seconds against `192.168.50.10:1883`. Check for `SID 1000004` in Suricata and `authentication_brute_force_anomaly` in `/var/log/smartcare-ml/ml-alerts.jsonl`.
- **S3a (Low-rate false sensor reading):** publish a valid JSON reading with an out-of-range temperature (e.g. `{"device_id":"smartcare-smoke-01","room":"cuisine","temperature_c":94.5,"smoke_ppm":68.0}`) to `smartcare/cuisine/telemetry` once every 3 seconds. Confirm that volumetric rules stay silent while Grafana's Z-score panel spikes to `59.92` (`semantic_false_data_injection`).
- **S3b (Unauthorized actuator command):** publish `UNLOCKED` to `smartcare/entree/door/cmd` and verify `SID 1000005`.
- **S4 (High-rate publish burst):** send >100 `PUBLISH` packets within 5 seconds and verify `SID 1000006` alongside `volumetric_dos_flood`.

## 5. Switch to hardened MQTTS mode (`:8883` TLS 1.3 + ACLs)

On the edge VM, switch both Mosquitto and the four namespace sensors to TLS 1.3 and per-device topic ACLs:

```bash
sudo /opt/smartcare/switch-mode.sh secure
```

Verify the hardened state:

1. `ss -tlnp | grep -E '1883|8883'` must show `0.0.0.0:8883` externally and `127.0.0.1:1883` bound to loopback only (used by the co-located Node-RED container).
2. `sudo tail -n 20 /opt/smartcare/mosquitto/log/mosquitto.log` must show all four sensors connecting on port `8883` (`Sending CONNACK ... (0, 0)`). If connections fail immediately with TCP `[RST, ACK]`, verify that `server.key`, `passwd`, and `acl.conf` are owned by `1883:1883` (the UID used inside `eclipse-mosquitto:2.0`); `switch-mode.sh` now enforces this automatically.
3. Capture on `VMnet1` in Wireshark with display filter `tls` to confirm telemetry appears strictly as `Application Data` (note that TLS 1.3 records carry legacy header version `0x0303` / `TLSv1.2` per RFC 8446 Section 5.1).
4. Optional manual host containment test on the edge VM:
   ```bash
   sudo iptables -I INPUT -s 192.168.50.130 -j DROP
   sudo iptables -L INPUT -v -n
   # Remove after testing:
   sudo iptables -D INPUT -s 192.168.50.130 -j DROP
   ```

To return the lab to the initial plaintext baseline, run `sudo /opt/smartcare/switch-mode.sh vulnerable`.
