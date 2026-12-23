#!/usr/bin/env python3
"""Offline verification of the Python MQTT window detector and 802.11 PCAP analyzer."""

from pathlib import Path
import sys

import joblib
from scapy.all import IP, PcapReader, Raw, TCP

REPO_ROOT = Path(__file__).resolve().parents[1]
ML_DIR = REPO_ROOT / "soc" / "ml-engine"
WIRELESS_DIR = REPO_ROOT / "soc" / "wireless"
sys.path.insert(0, str(ML_DIR))
sys.path.insert(0, str(WIRELESS_DIR))

import analyze_80211_pcap  # noqa: E402
import live_detector  # noqa: E402
import train_and_evaluate  # noqa: E402


def load_mqtt_window(pcap_path: Path) -> list[dict]:
    batch = []
    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            raw_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            auth_rej, max_z, _, _ = live_detector.extract_mqtt_insights(raw_bytes)
            batch.append({
                "ts": float(pkt.time),
                "src": pkt[IP].src,
                "dst": pkt[IP].dst,
                "dport": pkt[TCP].dport,
                "payload_len": len(raw_bytes),
                "auth_rej": auth_rej,
                "max_z": max_z,
            })
    return batch


def main() -> None:
    demo_dir = Path(__file__).resolve().parent
    artifact_dir = ML_DIR / "artifacts"
    if not (artifact_dir / "isolation_forest.joblib").exists():
        train_and_evaluate.main()

    model = joblib.load(artifact_dir / "isolation_forest.joblib")
    scaler = joblib.load(artifact_dir / "scaler.joblib")

    # 1. Benign telemetry window must stay normal.
    benign_batch = load_mqtt_window(demo_dir / "mqtt-benign.pcap")
    benign_res = live_detector.evaluate_batch(benign_batch, model, scaler, window_sec=5.0)
    print("Benign window verdict:", benign_res)
    assert not benign_res["is_anomaly"], f"Expected normal window, got {benign_res}"
    assert benign_res["max_z"] < 1.0

    # 2. Low-rate false data injection (94.5 C, 68.0 ppm) must trigger semantic FDI.
    fdi_batch = load_mqtt_window(demo_dir / "mqtt-fdi-stealth.pcap")
    fdi_res = live_detector.evaluate_batch(fdi_batch, model, scaler, window_sec=5.0)
    print("Stealth FDI window verdict:", fdi_res)
    assert fdi_res["is_anomaly"], "Expected stealth FDI window to be flagged"
    assert fdi_res["category"] == "semantic_false_data_injection"
    assert round(fdi_res["max_z"], 2) == 59.92

    # 3. Repeated CONNACK failures must trigger authentication anomaly.
    susp_batch = load_mqtt_window(demo_dir / "mqtt-suspicious.pcap")
    susp_res = live_detector.evaluate_batch(susp_batch, model, scaler, window_sec=5.0)
    print("Suspicious MQTT window verdict:", susp_res)
    assert susp_res["is_anomaly"]
    assert susp_res["auth_rej_sum"] == 7

    # 4. 802.11 management capture must flag both the Deauth burst and dual-BSSID SSID.
    wifi_summary = analyze_80211_pcap.analyze_pcap(str(demo_dir / "wifi-management.pcap"))
    categories = {item["category"] for item in wifi_summary["anomalies_detected"]}
    print("802.11 summary categories:", sorted(categories))
    assert "ieee80211_deauth_anomaly" in categories
    assert "ieee80211_multi_bssid_rogue_ap_indicator" in categories
    assert wifi_summary["total_deauth_frames"] == 12

    print("All offline Python detection checks passed.")


if __name__ == "__main__":
    main()
