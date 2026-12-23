# Offline PCAP replay and detector check

This directory contains four small, deterministic packet captures generated with Python's standard library ([`generate_pcaps.py`](generate_pcaps.py)). They let you test the repository's actual Suricata MQTT signatures ([`soc/suricata/local-iot-mqtt.rules`](../soc/suricata/local-iot-mqtt.rules)), the 5-second window anomaly detector ([`soc/ml-engine/live_detector.py`](../soc/ml-engine/live_detector.py)), and the 802.11 management-frame parser ([`soc/wireless/analyze_80211_pcap.py`](../soc/wireless/analyze_80211_pcap.py)) without setting up the three virtual machines.

## Captures

| Capture | Traffic modeled | Suricata result | Python detector result |
| --- | --- | --- | --- |
| [`mqtt-benign.pcap`](mqtt-benign.pcap) | Sensor `10.10.10.103` publishing four nominal kitchen readings (`22.5-22.8 C`, `3.0-3.2 ppm`) to `192.168.50.10:1883` | Zero alerts | `is_anomaly = False` (`max_z < 1.0`) |
| [`mqtt-suspicious.pcap`](mqtt-suspicious.pcap) | External host `192.168.50.130` subscribing to `#`, sending `UNLOCKED` to `smartcare/entree/door/cmd`, and receiving seven `CONNACK 0x05` rejects | Alerts on SIDs `1000002`, `1000003`, `1000004`, and `1000005` | `is_anomaly = True` (`auth_rej_sum = 7`) |
| [`mqtt-fdi-stealth.pcap`](mqtt-fdi-stealth.pcap) | Sensor IP `10.10.10.103` sending valid low-rate JSON containing one falsified reading (`94.5 C`, `68.0 ppm`) | Zero alerts (valid MQTT syntax, internal IP, low rate) | `is_anomaly = True`, `semantic_false_data_injection` (`max_z = 59.92`) |
| [`wifi-management.pcap`](wifi-management.pcap) | Raw 802.11 beacons advertising `SmartCare-IoT` from two BSSIDs plus 12 Deauthentication frames | Not applicable (`DLT_IEEE802_11`) | Flags `ieee80211_deauth_anomaly` and `ieee80211_multi_bssid_rogue_ap_indicator` |

Comparing `mqtt-suspicious.pcap` with `mqtt-fdi-stealth.pcap` illustrates why both detectors exist in the lab: byte-level signatures catch protocol violations immediately, while payload Z-score and window statistics catch low-rate sensor poisoning that looks syntactically normal to Suricata.

## Run locally on Ubuntu 24.04

With Suricata and Python 3 installed from the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r soc/ml-engine/requirements.txt

# 1. Regenerate captures and check fixture reproducibility
python3 demo/generate_pcaps.py

# 2. Replay the MQTT captures through Suricata using the lab rule file
log_dir=$(mktemp -d)
suricata -S soc/suricata/local-iot-mqtt.rules -k none -l "$log_dir" -r demo/mqtt-benign.pcap
test ! -s "$log_dir/fast.log"

rm -rf "$log_dir" && log_dir=$(mktemp -d)
suricata -S soc/suricata/local-iot-mqtt.rules -k none -l "$log_dir" -r demo/mqtt-suspicious.pcap
cat "$log_dir/fast.log"

# 3. Run the Python window and 802.11 checks
.venv/bin/python demo/verify_offline.py
```

The [GitHub Actions workflow](../.github/workflows/offline-verification.yml) runs these steps together with `shellcheck` on every push.

## Limits of these fixtures

Each capture isolates a specific rule or feature path using fixed addresses and synthetic TCP sequences. Passing this check confirms that the rules parse cleanly in Suricata 7, that TCP stream reassembly matches the intended MQTT byte offsets, and that the Python feature extractor behaves as documented. It does not measure throughput, packet-drop behavior, or false-positive rates on production traffic.
