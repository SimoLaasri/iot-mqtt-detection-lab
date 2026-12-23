#!/usr/bin/env python3
"""Simulate four home-care MQTT devices bound to 10.10.10.101-104 inside iot_ns."""

from datetime import datetime, timezone
import json
import os
import random
import ssl
import threading
import time

import paho.mqtt.client as mqtt

BROKER_HOST = os.getenv("BROKER_HOST", "192.168.50.10")
SECURITY_MODE = os.getenv("SECURITY_MODE", "vulnerable")
CA_CERT = os.getenv("CA_CERT", "/opt/smartcare/mosquitto/certs/ca.crt")
BIND_IPS = os.getenv("USE_BIND_IPS", "true").lower() == "true"
PORT = 8883 if SECURITY_MODE == "secure" else 1883

# Lab-only device credentials matching setup-edge.sh.
DEVICES = [
    {
        "name": "hallway-motion",
        "client_id": "smartcare-motion-01",
        "bind_ip": "10.10.10.101",
        "user": "motion01",
        "pass": os.getenv("MOTION_MQTT_PASSWORD", "Mot#2026"),
        "interval": 3.0,
    },
    {
        "name": "entry-door-lock",
        "client_id": "smartcare-door-01",
        "bind_ip": "10.10.10.102",
        "user": "door01",
        "pass": os.getenv("DOOR_MQTT_PASSWORD", "Door#2026"),
        "interval": 3.5,
    },
    {
        "name": "kitchen-smoke-temp",
        "client_id": "smartcare-smoke-01",
        "bind_ip": "10.10.10.103",
        "user": "smoke01",
        "pass": os.getenv("SMOKE_MQTT_PASSWORD", "Smoke#2026"),
        "interval": 2.5,
    },
    {
        "name": "patient-vitals",
        "client_id": "smartcare-vitals-01",
        "bind_ip": "10.10.10.104",
        "user": "vitals01",
        "pass": os.getenv("VITALS_MQTT_PASSWORD", "Vital#2026"),
        "interval": 3.0,
    },
]

shared_state = {
    "door_state": "LOCKED",
    "siren_state": "OFF",
    "light_state": "OFF",
    "ventilation_state": "CLOSED",
}


def make_client(dev: dict) -> mqtt.Client:
    try:
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=dev["client_id"],
            protocol=mqtt.MQTTv311,
        )
    except AttributeError:
        client = mqtt.Client(client_id=dev["client_id"], protocol=mqtt.MQTTv311)

    client.username_pw_set(dev["user"], dev["pass"])

    if SECURITY_MODE == "secure":
        client.tls_set(
            ca_certs=CA_CERT,
            cert_reqs=ssl.CERT_REQUIRED,
            tls_version=ssl.PROTOCOL_TLS_CLIENT,
        )
        client.tls_insecure_set(False)

    def on_connect(c, _userdata, _flags, _rc, *_args):
        print(f"{dev['name']} ({dev['bind_ip']}) connected to {BROKER_HOST}:{PORT} [{SECURITY_MODE}]")
        if dev["user"] == "door01":
            c.subscribe("smartcare/entree/door/cmd")
            c.subscribe("smartcare/entree/siren/cmd")
        elif dev["user"] == "motion01":
            c.subscribe("smartcare/couloir/light/cmd")
        elif dev["user"] == "smoke01":
            c.subscribe("smartcare/cuisine/ventilation/cmd")

    def on_message(_c, _userdata, msg):
        payload = msg.payload.decode("utf-8", errors="ignore").strip()
        if msg.topic == "smartcare/entree/door/cmd" and payload in ("LOCKED", "UNLOCKED"):
            shared_state["door_state"] = payload
            print(f"door actuator -> {shared_state['door_state']}")
        elif msg.topic == "smartcare/entree/siren/cmd":
            shared_state["siren_state"] = payload
            print(f"siren actuator -> {shared_state['siren_state']}")
        elif msg.topic == "smartcare/couloir/light/cmd":
            shared_state["light_state"] = payload
        elif msg.topic == "smartcare/cuisine/ventilation/cmd":
            shared_state["ventilation_state"] = payload

    client.on_connect = on_connect
    client.on_message = on_message
    return client


def run_device(dev: dict) -> None:
    client = make_client(dev)
    bind_addr = dev["bind_ip"] if BIND_IPS else ""

    while True:
        try:
            if bind_addr:
                client.connect(BROKER_HOST, PORT, keepalive=60, bind_address=bind_addr)
            else:
                client.connect(BROKER_HOST, PORT, keepalive=60)
            client.loop_start()
            break
        except Exception as exc:
            print(f"waiting for broker ({dev['name']}): {exc}")
            time.sleep(3)

    while True:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            if dev["user"] == "motion01":
                motion = random.random() < 0.18
                msg = {
                    "device_id": dev["client_id"],
                    "room": "couloir",
                    "motion": motion,
                    "light": shared_state["light_state"],
                    "lux": round(random.gauss(140.0 if not motion else 320.0, 12.0), 1),
                    "ts": now_iso,
                }
                client.publish("smartcare/couloir/motion", json.dumps(msg), qos=0)

            elif dev["user"] == "door01":
                msg = {
                    "device_id": dev["client_id"],
                    "room": "entree",
                    "state": shared_state["door_state"],
                    "siren": shared_state["siren_state"],
                    "battery_pct": 94,
                    "ts": now_iso,
                }
                client.publish("smartcare/entree/door", json.dumps(msg), qos=1)

            elif dev["user"] == "smoke01":
                msg = {
                    "device_id": dev["client_id"],
                    "room": "cuisine",
                    "temperature_c": round(random.gauss(22.6, 0.45), 2),
                    "humidity_pct": round(random.gauss(47.5, 1.2), 1),
                    "smoke_ppm": round(max(0.5, random.gauss(3.1, 0.5)), 2),
                    "ventilation": shared_state["ventilation_state"],
                    "ts": now_iso,
                }
                client.publish("smartcare/cuisine/telemetry", json.dumps(msg), qos=0)

            elif dev["user"] == "vitals01":
                msg = {
                    "device_id": dev["client_id"],
                    "patient": "Mme_Amina_78ans",
                    "heart_rate_bpm": int(round(random.gauss(74, 2.5))),
                    "spo2_pct": random.choice([97, 98, 98, 99]),
                    "fall_detected": False,
                    "ts": now_iso,
                }
                client.publish("smartcare/sante/vitals", json.dumps(msg), qos=0)

        except Exception as exc:
            print(f"publish error ({dev['name']}): {exc}")

        time.sleep(max(1.0, dev["interval"] + random.uniform(-0.15, 0.15)))


def main() -> None:
    print(f"Starting sensor simulator (mode={SECURITY_MODE}, broker={BROKER_HOST}:{PORT})")
    for dev in DEVICES:
        threading.Thread(target=run_device, args=(dev,), daemon=True).start()
        time.sleep(0.3)

    while True:
        time.sleep(10)


if __name__ == "__main__":
    main()
