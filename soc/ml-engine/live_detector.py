#!/usr/bin/env python3
"""Passive 5-second window anomaly detector for mirrored MQTT traffic.

Combines an Isolation Forest model over seven flow/payload statistics with
explicit threshold checks on physical sensor Z-score, MQTT CONNACK failures,
and packet rate. Exposes Prometheus gauges on :9105 and appends JSONL alerts
for Promtail/Loki ingestion.
"""

from datetime import datetime, timezone
import json
import os
import threading
import time

import joblib
import numpy as np
from prometheus_client import Counter, Gauge, start_http_server
from scapy.all import AsyncSniffer, IP, Raw, TCP

IOT_IFACE = os.getenv("IOT_IFACE", "ens34")
BROKER_IP = os.getenv("BROKER_IP", "192.168.50.10")
WINDOW_SEC = float(os.getenv("WINDOW_SEC", "5.0"))
ALERT_LOG = os.getenv("ALERT_LOG", "/var/log/smartcare-ml/ml-alerts.jsonl")
EXPORTER_PORT = int(os.getenv("EXPORTER_PORT", "9105"))
ARTIFACT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "artifacts")

# Expected nominal (mean, std) ranges for plaintext telemetry payloads.
BASELINES = {
    "temperature_c": (22.6, 1.2),
    "smoke_ppm": (3.1, 1.5),
    "heart_rate_bpm": (74.0, 6.0),
}

G_SCORE = Gauge("smartcare_ml_risk_score", "Normalized anomaly risk score in [0, 1]")
G_ANOMALY_FLAG = Gauge("smartcare_ml_is_anomalous", "1 if current window is flagged, 0 otherwise")
G_PKT_RATE = Gauge("smartcare_window_pkt_rate", "Mirrored IoT/MQTT packet rate per second")
G_ZSCORE = Gauge("smartcare_max_sensor_zscore", "Maximum physical sensor Z-score in window")
G_TEMP = Gauge("smartcare_kitchen_temp_celsius", "Latest observed kitchen temperature")
G_SMOKE = Gauge("smartcare_kitchen_smoke_ppm", "Latest observed kitchen smoke level")
C_ANOMALIES = Counter("smartcare_ml_anomalies_total", "Flagged windows by category", ["category"])

lock = threading.Lock()
window_packets: list[dict] = []


def extract_mqtt_insights(raw_bytes: bytes):
    """Inspect plaintext MQTT payload bytes for CONNACK rejects and JSON telemetry values."""
    auth_rejected = 0
    max_z = 0.0
    temp_val = None
    smoke_val = None

    # MQTT CONNACK fixed header (0x20, remaining length 0x02) with return code >= 4.
    if len(raw_bytes) >= 4 and raw_bytes[0] == 0x20 and raw_bytes[1] == 0x02 and raw_bytes[3] >= 4:
        auth_rejected = 1

    if b"{" in raw_bytes and b"}" in raw_bytes:
        try:
            start = raw_bytes.index(b"{")
            end = raw_bytes.rindex(b"}") + 1
            data = json.loads(raw_bytes[start:end].decode("utf-8", errors="ignore"))
            if isinstance(data, dict):
                for field, (mu, sigma) in BASELINES.items():
                    if field in data and isinstance(data[field], (int, float)):
                        z = abs(float(data[field]) - mu) / sigma
                        max_z = max(max_z, z)
                if "temperature_c" in data and isinstance(data["temperature_c"], (int, float)):
                    temp_val = float(data["temperature_c"])
                if "smoke_ppm" in data and isinstance(data["smoke_ppm"], (int, float)):
                    smoke_val = float(data["smoke_ppm"])
        except Exception:
            pass

    return auth_rejected, max_z, temp_val, smoke_val


def classify_reason(pkt_rate: float, auth_rej: int, max_z: float) -> str:
    if max_z >= 4.5:
        return "semantic_false_data_injection"
    if auth_rej >= 4:
        return "authentication_brute_force_anomaly"
    if pkt_rate >= 30.0:
        return "volumetric_dos_flood"
    return "behavioral_flow_anomaly"


def on_packet(pkt) -> None:
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return
    ip_layer = pkt[IP]
    tcp_layer = pkt[TCP]

    if 22 in (tcp_layer.sport, tcp_layer.dport) or 1880 in (tcp_layer.sport, tcp_layer.dport):
        return
    if BROKER_IP not in (ip_layer.src, ip_layer.dst):
        return

    raw_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    auth_rej, max_z, temp_val, smoke_val = extract_mqtt_insights(raw_bytes)

    if temp_val is not None:
        G_TEMP.set(temp_val)
    if smoke_val is not None:
        G_SMOKE.set(smoke_val)

    entry = {
        "ts": time.time(),
        "src": ip_layer.src,
        "dst": ip_layer.dst,
        "dport": tcp_layer.dport,
        "payload_len": len(raw_bytes),
        "auth_rej": auth_rej,
        "max_z": max_z,
    }
    with lock:
        window_packets.append(entry)


def evaluate_batch(batch: list[dict], model, scaler, window_sec: float = WINDOW_SEC) -> dict:
    """Compute the 7-feature window vector, Isolation Forest score, and guardrail verdict."""
    pkt_rate = len(batch) / window_sec
    timestamps = [p["ts"] for p in batch]
    iats_ms = np.diff(timestamps) * 1000.0
    iat_mean = float(np.mean(iats_ms)) if len(iats_ms) > 0 else 500.0
    iat_std = float(np.std(iats_ms)) if len(iats_ms) > 0 else 100.0

    payloads = [p["payload_len"] for p in batch if p["payload_len"] > 0]
    payload_mean = float(np.mean(payloads)) if payloads else 40.0

    external_ips = {p["src"] for p in batch if p["src"] != BROKER_IP}
    unique_srcs = float(max(1, len(external_ips)))
    auth_rej_sum = int(sum(p["auth_rej"] for p in batch))
    max_z = float(max(p["max_z"] for p in batch))

    vec = np.array([[pkt_rate, iat_mean, iat_std, payload_mean, unique_srcs, float(auth_rej_sum), max_z]])
    vec_s = scaler.transform(vec)

    raw_pred = int(model.predict(vec_s)[0])
    raw_decision = float(-model.decision_function(vec_s)[0])
    risk_score = float(1.0 / (1.0 + np.exp(-10.0 * (raw_decision - 0.02))))

    is_anomaly = (
        (raw_pred == -1 and raw_decision > 0.02)
        or (max_z >= 4.5)
        or (auth_rej_sum >= 4)
        or (pkt_rate >= 25.0)
    )
    if is_anomaly and risk_score < 0.74:
        risk_score = min(0.99, 0.76 + 0.02 * max_z)

    return {
        "is_anomaly": is_anomaly,
        "risk_score": risk_score,
        "category": classify_reason(pkt_rate, auth_rej_sum, max_z) if is_anomaly else "normal",
        "external_ips": external_ips,
        "pkt_rate": pkt_rate,
        "iat_mean": iat_mean,
        "payload_mean": payload_mean,
        "auth_rej_sum": auth_rej_sum,
        "max_z": max_z,
    }


def main() -> None:
    os.makedirs(os.path.dirname(ALERT_LOG), exist_ok=True)
    model_path = os.path.join(ARTIFACT_DIR, "isolation_forest.joblib")
    scaler_path = os.path.join(ARTIFACT_DIR, "scaler.joblib")

    if not os.path.exists(model_path):
        print("Serialized model not found; fitting initial Isolation Forest artifacts...")
        import train_and_evaluate
        train_and_evaluate.main()

    model = joblib.load(model_path)
    scaler = joblib.load(scaler_path)

    start_http_server(EXPORTER_PORT)
    print(f"Prometheus exporter listening on :{EXPORTER_PORT}; sniffing {IOT_IFACE}")

    sniffer = AsyncSniffer(iface=IOT_IFACE, prn=on_packet, store=False)
    sniffer.start()

    while True:
        time.sleep(WINDOW_SEC)
        with lock:
            batch = window_packets[:]
            window_packets.clear()

        if len(batch) < 2:
            G_PKT_RATE.set(len(batch) / WINDOW_SEC)
            G_SCORE.set(0.08)
            G_ANOMALY_FLAG.set(0)
            G_ZSCORE.set(0.0)
            continue

        res = evaluate_batch(batch, model, scaler, WINDOW_SEC)
        G_PKT_RATE.set(round(res["pkt_rate"], 2))
        G_ZSCORE.set(round(res["max_z"], 2))
        G_SCORE.set(round(res["risk_score"], 4))
        G_ANOMALY_FLAG.set(1 if res["is_anomaly"] else 0)

        if res["is_anomaly"]:
            category = res["category"]
            C_ANOMALIES.labels(category=category).inc()
            ext = res["external_ips"]
            suspect_ips = sorted(ip for ip in ext if not ip.startswith("10.10.10.")) or sorted(ext)
            alert_record = {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "engine": "SmartCare-IsolationForest-ML",
                "severity": "CRITICAL" if res["risk_score"] >= 0.80 else "HIGH",
                "category": category,
                "risk_score": round(res["risk_score"], 3),
                "suspect_ips": suspect_ips,
                "features": {
                    "pkt_rate_s": round(res["pkt_rate"], 2),
                    "iat_mean_ms": round(res["iat_mean"], 1),
                    "payload_mean_b": round(res["payload_mean"], 1),
                    "auth_rejects": res["auth_rej_sum"],
                    "max_sensor_zscore": round(res["max_z"], 2),
                },
            }
            line = json.dumps(alert_record)
            print(line)
            with open(ALERT_LOG, "a", encoding="utf-8") as f:
                f.write(line + "\n")


if __name__ == "__main__":
    main()
