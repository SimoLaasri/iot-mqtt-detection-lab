# IoT & MQTT Intrusion Detection Lab

[![Offline detection check](https://github.com/SimoLaasri/iot-mqtt-detection-lab/actions/workflows/offline-verification.yml/badge.svg)](https://github.com/SimoLaasri/iot-mqtt-detection-lab/actions/workflows/offline-verification.yml)

A 3-VM wireless/IoT detection and hardening lab combining **Eclipse Mosquitto**, **Node-RED**, kernel packet mirroring (`iptables -j TEE`), **Suricata 7** custom MQTT rules, a Python 5-second window anomaly detector (**Isolation Forest** + physical sensor Z-score), and a **Prometheus / Loki / Grafana** monitoring stack, followed by **MQTTS (TLS 1.3)** and per-topic ACL hardening.

I built and ran the multi-VM environment for an ISMAGI 5th-year wireless and IoT security course (*Transmission sécurisée des données*, 2026–2027). The submitted French report is coauthored with **Salaheddine Haidarah**.

**Status:** Complete 3-VM lab run with captured logs, Grafana/Wireshark screenshots, and an [offline PCAP verification workflow](demo/README.md) that runs without VMs. Read [evidence and detection limits](docs/evidence-and-limitations.md) before interpreting the alert excerpts or ML metrics.

## Try the offline demo

[Replay four small PCAP fixtures](demo/README.md) against [`soc/suricata/local-iot-mqtt.rules`](soc/suricata/local-iot-mqtt.rules), the Python window detector, and the 802.11 management-frame parser. Benign telemetry triggers zero alerts; external wildcard subscription, failed logins, and a door `UNLOCKED` command trigger Suricata SIDs `1000002`–`1000005`; a low-rate falsified temperature reading (`94.5 C`) bypasses Suricata as expected and is caught by the payload Z-score check (`59.92` sigma).

## What the lab does

- Isolates four simulated MQTT sensors/actuators (`10.10.10.101`–`.104`) inside a Linux network namespace (`iot_ns`) with `tc netem` delay and packet loss, publishing to Mosquitto and Node-RED on `192.168.50.10`.
- Mirrors traffic out-of-band from the edge gateway to a passive SOC VM (`192.168.50.30`) using `iptables -t mangle -j TEE` instead of relying on hypervisor promiscuous delivery alone.
- Runs Suricata 7 for byte-level MQTT and TCP rate signatures alongside a Python service that scores 5-second traffic windows and exports metrics/logs to Prometheus, Loki, and Grafana.
- Hardens the broker by closing external port `1883`, enforcing TLS 1.3 on port `8883` with a local X.509 CA, restricting each device account via `acl.conf`, and testing manual host containment with `iptables DROP`.

Both detectors operate **passively** on mirrored packets. Automated firewall blocking is not wired to Grafana, wireless channel impairments in the live topology are emulated at Layer 3 with `tc netem` (the 802.11 Deauth/beacon parser in `soc/wireless/` is an offline PCAP tool), and enabling TLS 1.3 intentionally blinds passive SPAN inspection of MQTT JSON payloads.

## Architecture

```mermaid
flowchart LR
    NS["iot_ns sensors<br/>10.10.10.101-104<br/>veth + tc netem"] --> EDGE["Edge VM · 192.168.50.10<br/>Mosquitto :1883 / :8883 TLS<br/>Node-RED :1880"]
    KALI["Kali VM · 192.168.50.130<br/>Test scenarios S1-S4"] --> EDGE
    EDGE -. "iptables -t mangle -j TEE" .-> SOC["SOC VM · 192.168.50.30<br/>Suricata 7 + Python ML"]
    SOC --> SIEM["Prometheus · Loki · Grafana :3000"]
```

See [architecture and packet mirroring](docs/architecture.md) for the namespace routing, `RETURN` rules preventing mirror loops, and the duplicate-frame behavior observed when combining `TEE` with a promiscuous VMware Host-Only NIC.

## Detection scenarios

| Scenario | Suricata / Python signal | Interpretation and limits |
|---|---|---|
| **S1 · Recon & `#` subscribe** | SID `1000001` (SYN burst), SID `1000002` (`SUBSCRIBE #`), SID `1000003` (external plaintext `CONNECT`) | Confirms an external host connected in cleartext and requested the root wildcard; does not apply once port `1883` is closed |
| **S2 · MQTT auth failures** | SID `1000004` (`CONNACK` code `>= 4`, threshold 5/10s); ML `authentication_brute_force_anomaly` | Counts rejected plaintext `CONNACK` responses; under TLS (`:8883`), payload return codes are encrypted and only SYN rates (SID `1000007`) remain visible on the mirror |
| **S3a · Low-rate false data** | No volumetric Suricata alert; Python `semantic_false_data_injection` (`Z = 59.92`, risk `0.99`) | Caught because plaintext JSON temperature (`94.5 C`) deviates sharply from the `22.6 C` baseline; requires broker-side telemetry once TLS is enabled |
| **S3b · Smart-lock `UNLOCKED`** | SID `1000005` (`smartcare/entree/door/cmd` + `UNLOCKED`) | Matches literal topic and payload bytes from non-loopback clients on port `1883`; prevented structurally by `acl.conf` in secure mode |
| **S4 · MQTT publish flood** | SID `1000006` (100 `PSH+ACK` in 5s); ML `volumetric_dos_flood` (`321.2 pkt/s`, mean IAT `2.5 ms`) | Flags high packet rate toward `:1883`, not confirmed broker exhaustion |

## Project materials

- [Submitted report — French PDF](reports/rapport-iot-detection-fr.pdf)
- [Edge gateway setup, broker configs, and sensor simulator](edge/)
- [SOC setup, Suricata rules, ML detector, and Grafana stack](soc/)
- [Offline PCAP fixtures and verification script](demo/)
- [Sample Suricata, ML, and `iptables -t mangle` logs from the VM run](logs/)
- [Architecture notes](docs/architecture.md) · [Rebuild guide](docs/lab-guide.md) · [Evidence and detection limits](docs/evidence-and-limitations.md)

## Live SOC dashboard & packet captures

![Grafana dashboard showing risk score spikes, packet-rate burst during S4, Suricata EVE alerts, and ML JSONL alerts](assets/grafana-soc-timeline.png)

*Grafana SOC dashboard (`192.168.50.30:3000`) captured during the November 26, 2026 run across scenarios S2–S4, correlating Prometheus anomaly metrics with Suricata `eve.json` and Python JSONL alert streams.*

<details>
<summary>Additional capture: low-rate false data injection (S3a) Z-score spike</summary>

![Grafana panel showing kitchen temperature jumping to 94.5 C and sensor Z-score reaching 59.92 sigma](assets/grafana-fdi-zscore.png)

Five falsified readings sent 3 seconds apart stayed below packet-rate thresholds while raising the physical Z-score to `59.92`.

</details>

<details>
<summary>Additional capture: Wireshark verification after switching to MQTTS (TLS 1.3)</summary>

![Wireshark capture on port 8883 showing encrypted TLS Application Data frames between 10.10.10.101-104 and 192.168.50.10](assets/wireshark-mqtts-tls.png)

Telemetry between `10.10.10.101`–`.104` and `192.168.50.10:8883` encapsulated as TLS `Application Data` after running `switch-mode.sh secure`.

</details>

## Rebuilding the lab

The full topology uses two Ubuntu Server 24.04 VMs (`192.168.50.10` and `192.168.50.30`) and a Kali Linux test host (`192.168.50.130`) connected to an isolated VMware Host-Only network (`192.168.50.0/24`). Configure static addresses on the Host-Only NICs first, then copy `edge/` and `soc/` to their respective machines:

```bash
# On the edge VM (192.168.50.10)
sudo bash edge/setup-edge.sh

# On the SOC VM (192.168.50.30)
sudo bash soc/setup-soc.sh
```

Follow the [rebuild guide](docs/lab-guide.md) to verify `TEE` packet counters, confirm a quiet nominal baseline in Grafana, and switch Mosquitto to TLS 1.3 (`sudo /opt/smartcare/switch-mode.sh secure`).

## What I learned

Building this after an earlier [Snort 2.9 NIDS lab](https://github.com/SimoLaasri/nids-snort-network-security) forced me to deal with failure modes that did not show up in static rule tests:

- **Packet mirroring quirks:** `iptables -j TEE` solved visibility for the internal `iot_ns` `veth` link, but mirroring the external `ens34` NIC while `VM 3` was also in promiscuous mode on VMware `VMnet1` delivered external packets twice (~200 µs apart in `suricata-fast.sample.log`).
- **Baseline drift between model assumptions and real wire traffic:** the first Isolation Forest model was calibrated on sensor `PUBLISH` rates alone (~2.2 pkt/s) and immediately false-positived at `0.73` on idle SPAN traffic because mirrored TCP `ACK` segments and Node-RED replies brought actual baseline traffic to ~4.3 pkt/s.
- **Hardening vs. availability and visibility:** during the first switch to TLS on port `8883`, Mosquitto dropped root privileges to `UID 1883`, failed to read a `0600 root:root` `server.key`, and rejected every sensor with `[RST, ACK]`. Fixing ownership restored encrypted telemetry, at the cost of making JSON payloads opaque to the passive SPAN detector.

**Author:** Mohammed Laasri. The French report in `reports/` is coauthored with Salaheddine Haidarah.
