# Evidence and detection limits

## Provenance and credit

The French engineering report ([`reports/rapport-iot-detection-fr.pdf`](../reports/rapport-iot-detection-fr.pdf)) is coauthored by **Mohammed Laasri** and **Salaheddine Haidarah** for ISMAGI (5th year Cybersecurity & Cloud Computing, academic year 2026–2027).

Unlike my earlier [Snort 2.9 repository](https://github.com/SimoLaasri/nids-snort-network-security) (where original VMs had been formatted), the log excerpts in [`logs/`](../logs/) and screenshots in [`assets/`](../assets/) come directly from the live November 26, 2026 three-VM run:

- [`logs/suricata-fast.sample.log`](../logs/suricata-fast.sample.log) — representative lines extracted verbatim from the 293-line `/var/log/suricata/fast.log` archive.
- [`logs/ml-alerts.sample.jsonl`](../logs/ml-alerts.sample.jsonl) — representative entries from the 166-line `/var/log/smartcare-ml/ml-alerts.jsonl` archive.
- [`logs/iptables-mangle.sample.txt`](../logs/iptables-mangle.sample.txt) — `iptables -t mangle -L -v -n` output captured on `VM 1` after running scenarios S1–S4.

During portfolio preparation, the shell scripts and Python comments were translated to English, container file permissions were tightened from lab-time `chmod 777`/`644` shortcuts to explicit container UIDs (`1883`, `472`, `10001`), `nodered/node-red` was pinned to a fixed tag, and the [offline PCAP replay check](../demo/README.md) was added for CI verification. Alert `msg` strings in [`local-iot-mqtt.rules`](../soc/suricata/local-iot-mqtt.rules) retain their original French text so they match the sample logs and report figures.

## What each Suricata signature proves — and what it misses

- **SID 1000001 (SYN scan):** alerts after 15 TCP `SYN` packets in 5 seconds from an address outside `[10.10.10.0/24, 192.168.50.10, .30, .1]`. Rapid connection bursts (including aggressive MQTT login loops opening a new socket per attempt, as seen at `20:30:20` in `suricata-fast.sample.log`) also cross this threshold, whereas slow scans below 3 SYN/s do not.
- **SID 1000002 (Wildcard `#` subscribe):** matches byte `0x82` (`SUBSCRIBE`) followed by `0x00 0x01 0x23` (`#`) on plaintext port `1883`. Multi-level subscriptions beneath a prefix (such as `smartcare/#`) have topic length > 1 and will not match `|00 01 23|`.
- **SID 1000003 (External plaintext MQTT `CONNECT`):** flags any cleartext MQTT client outside `10.10.10.0/24`. In our topology this acts as an asset-boundary policy rule rather than proof of malicious intent.
- **SID 1000004 (Repeated `CONNACK` rejects):** inspects server-to-client plaintext `CONNACK` packets (`0x20 0x02 0x00 RC`) with `RC >= 4`, alerting above 5 failures in 10 seconds per destination IP. Once TLS is enabled on `:8883`, return codes are encrypted and invisible to passive DPI.
- **SID 1000005 (`door/cmd` `UNLOCKED`):** matches literal ASCII topic and payload strings from non-loopback sources on port `1883` (`Node-RED` uses `127.0.0.1:1883`). It is a domain-specific plaintext policy rule, not a general authorization control; actual prevention comes from `acl.conf` in secure mode.
- **SID 1000006 & 1000007 (Flood thresholds):** count `PSH+ACK` frames to `:1883` (100 in 5s) or `SYN` frames to `:8883` (35 in 5s). Crossing a packet-rate threshold shows elevated load, not confirmed service degradation.

### Duplicate alert pairs (~200 µs apart) in `suricata-fast.sample.log`

In [`logs/suricata-fast.sample.log`](../logs/suricata-fast.sample.log), external alerts often appear in pairs ~160–220 µs apart (for example `20:23:46.682520` and `20:23:46.682735` on `SID 1000002`). Traffic inside `iot_ns` (`10.10.10.0/24`) only reached `VM 3` via `iptables -j TEE`, whereas external `192.168.50.130 <-> 192.168.50.10` frames on VMware `VMnet1` reached the promiscuous `ens34` capture NIC both directly over the virtual switch and via the `ens34` `TEE` rule. Doubling external packet counts caused thresholds like `SID 1000004` and `SID 1000006` to trigger roughly twice as fast during the VM run. [`edge/setup-edge.sh`](../edge/setup-edge.sh) now exposes `MIRROR_EXTERNAL_IFACE` to disable `ens34` mirroring when the hypervisor switch already delivers external frames.

## Machine learning detector scope and caveats

1. **Parametric synthetic training distribution:** [`train_and_evaluate.py`](../soc/ml-engine/train_and_evaluate.py) fits `IsolationForest`, `OneClassSVM`, and `LocalOutlierFactor` on 1,800 synthetic 5-second windows parameterized around the lab's measured normal baseline (`~4.3 pkt/s`, mean IAT `~240 ms`), and evaluates them on a 750-window synthetic holdout (`ROC-AUC = 0.9940`, `219 TP`, `11 FP`, `489 TN`, `31 FN`). Those metrics measure separation on the synthetic generator, not generalization across external datasets such as CICIoT2023 or MQTTset.
2. **Hybrid guardrails in live scoring:** [`live_detector.py`](../soc/ml-engine/live_detector.py) combines the Isolation Forest decision score with explicit threshold rules (`max_z >= 4.5`, `auth_rej_sum >= 4`, `pkt_rate >= 25.0`). Calling it purely "unsupervised zero-day AI" would overstate what the code does: the Z-score check on parsed JSON fields (`temperature_c`, `smoke_ppm`, `heart_rate_bpm`) is what deterministically catches single-packet sensor poisoning like S3a (`94.5 C` -> `Z = 59.92`).
3. **Baseline shift after enabling TLS (`20:48:03Z` log entry):** the final line of [`logs/ml-alerts.sample.jsonl`](../logs/ml-alerts.sample.jsonl) records `behavioral_flow_anomaly` against the legitimate sensors (`10.10.10.101`–`.104`) with `payload_mean_b: 40.0` and `max_sensor_zscore: 0.0` right after switching to port `8883`. When initial TLS handshakes hit `[RST, ACK]` (0-byte TCP payloads), `live_detector.py` fell back to `payload_mean = 40.0` bytes, and even after TLS succeeded, encrypted records shift payload-size distributions while keeping `max_sensor_zscore` at `0.0`. A passive flow model trained on plaintext `:1883` must be re-fit separately for `:8883` TLS traffic, and semantic sensor validation has to move onto the broker or edge controller post-decryption.

## Wireless scope

Live experiments ran over virtual Ethernet interfaces with `tc netem` delay and packet loss (`15ms ± 5ms`, `0.8%` loss). Scenario S5 (physical or public-dataset 802.11 capture replay) was not executed during the November 26 VM session; [`soc/wireless/analyze_80211_pcap.py`](../soc/wireless/analyze_80211_pcap.py) is verified offline in CI against [`demo/wifi-management.pcap`](../demo/wifi-management.pcap).
