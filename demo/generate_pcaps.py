#!/usr/bin/env python3
"""Generate deterministic Ethernet/MQTT and 802.11 PCAP fixtures using stdlib only."""

from ipaddress import IPv4Address
from pathlib import Path
import struct

BASE_TS = 1732652400
ETH_CLIENT_TO_SERVER = bytes.fromhex("020000000010 020000000099 0800")
ETH_SERVER_TO_CLIENT = bytes.fromhex("020000000099 020000000010 0800")


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_tcp_frame(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    to_server: bool = True,
    ip_id: int = 1,
) -> bytes:
    src = IPv4Address(src_ip).packed
    dst = IPv4Address(dst_ip).packed
    tcp_len = 20 + len(payload)

    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        5 << 4,
        flags,
        64240,
        0,
        0,
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, tcp_len)
    tcp_csum = internet_checksum(pseudo + tcp_hdr + payload)
    tcp_hdr = tcp_hdr[:16] + struct.pack("!H", tcp_csum) + tcp_hdr[18:]

    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + tcp_len,
        ip_id & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        src,
        dst,
    )
    ip_csum = internet_checksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", ip_csum) + ip_hdr[12:]

    eth = ETH_CLIENT_TO_SERVER if to_server else ETH_SERVER_TO_CLIENT
    return eth + ip_hdr + tcp_hdr + payload


class TcpSessionBuilder:
    """Emit a valid bidirectional TCP packet sequence so stream IDS engines track state."""

    def __init__(self, client_ip: str, server_ip: str, client_port: int, server_port: int, start_us: int):
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.client_port = client_port
        self.server_port = server_port
        self.c_seq = 1000
        self.s_seq = 5000
        self.ip_id = 100
        self.cur_us = start_us
        self.packets: list[tuple[int, int, bytes]] = []

    def _push(self, frame: bytes, step_us: int = 1000) -> None:
        sec = BASE_TS + (self.cur_us // 1_000_000)
        usec = self.cur_us % 1_000_000
        self.packets.append((sec, usec, frame))
        self.cur_us += step_us
        self.ip_id += 1

    def handshake(self) -> None:
        # SYN, SYN+ACK, ACK
        self._push(build_tcp_frame(self.client_ip, self.server_ip, self.client_port, self.server_port, self.c_seq, 0, 0x02, to_server=True, ip_id=self.ip_id))
        self.c_seq += 1
        self._push(build_tcp_frame(self.server_ip, self.client_ip, self.server_port, self.client_port, self.s_seq, self.c_seq, 0x12, to_server=False, ip_id=self.ip_id))
        self.s_seq += 1
        self._push(build_tcp_frame(self.client_ip, self.server_ip, self.client_port, self.server_port, self.c_seq, self.s_seq, 0x10, to_server=True, ip_id=self.ip_id))

    def client_send(self, payload: bytes, delay_us: int = 2000) -> None:
        self._push(build_tcp_frame(self.client_ip, self.server_ip, self.client_port, self.server_port, self.c_seq, self.s_seq, 0x18, payload, to_server=True, ip_id=self.ip_id), delay_us)
        self.c_seq += len(payload)
        self._push(build_tcp_frame(self.server_ip, self.client_ip, self.server_port, self.client_port, self.s_seq, self.c_seq, 0x10, to_server=False, ip_id=self.ip_id), 1000)

    def server_send(self, payload: bytes, delay_us: int = 2000) -> None:
        self._push(build_tcp_frame(self.server_ip, self.client_ip, self.server_port, self.client_port, self.s_seq, self.c_seq, 0x18, payload, to_server=False, ip_id=self.ip_id), delay_us)
        self.s_seq += len(payload)
        self._push(build_tcp_frame(self.client_ip, self.server_ip, self.client_port, self.server_port, self.c_seq, self.s_seq, 0x10, to_server=True, ip_id=self.ip_id), 1000)


def encode_varint(length: int) -> bytes:
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length > 0:
            digit |= 0x80
        out.append(digit)
        if length == 0:
            break
    return bytes(out)


def mqtt_connect(client_id: str) -> bytes:
    cid = client_id.encode("utf-8")
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack("!H", len(cid)) + cid
    return b"\x10" + encode_varint(len(body)) + body


def mqtt_connack(return_code: int) -> bytes:
    return struct.pack("!BBBB", 0x20, 0x02, 0x00, return_code)


def mqtt_subscribe_wildcard() -> bytes:
    # Packet ID 1, topic filter "#" (0x00 0x01 0x23), QoS 0
    body = b"\x00\x01\x00\x01\x23\x00"
    return b"\x82" + encode_varint(len(body)) + body


def mqtt_publish(topic: str, payload: str) -> bytes:
    t_bytes = topic.encode("utf-8")
    p_bytes = payload.encode("utf-8")
    body = struct.pack("!H", len(t_bytes)) + t_bytes + p_bytes
    return b"\x30" + encode_varint(len(body)) + body


def write_pcap(path: Path, records: list[tuple[int, int, bytes]], linktype: int = 1) -> None:
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    chunks = [global_hdr]
    for sec, usec, frame in sorted(records, key=lambda r: (r[0], r[1])):
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def generate_benign_mqtt(path: Path) -> None:
    # Three legitimate 10.10.10.0/24 sensors sequential across a 5s window (~27 packets, ~190ms mean IAT).
    records: list[tuple[int, int, bytes]] = []
    devices = [
        (
            "10.10.10.101",
            42101,
            "smartcare-motion-01",
            "smartcare/couloir/motion",
            '{"device_id":"smartcare-motion-01","room":"couloir","motion":false,"light":"OFF","lux":141.2,"ts":"2026-11-26T20:00:00Z"}',
            0,
        ),
        (
            "10.10.10.103",
            42103,
            "smartcare-smoke-01",
            "smartcare/cuisine/telemetry",
            '{"device_id":"smartcare-smoke-01","room":"cuisine","temperature_c":22.6,"humidity_pct":47.5,"smoke_ppm":3.1,"ventilation":"CLOSED","ts":"2026-11-26T20:00:02Z"}',
            1_650_000,
        ),
        (
            "10.10.10.104",
            42104,
            "smartcare-vitals-01",
            "smartcare/sante/vitals",
            '{"device_id":"smartcare-vitals-01","patient":"resident_01","heart_rate_bpm":74,"spo2_pct":98,"fall_detected":false,"ts":"2026-11-26T20:00:04Z"}',
            3_300_000,
        ),
    ]
    for ip_addr, sport, cid, topic, payload, offset_us in devices:
        sess = TcpSessionBuilder(ip_addr, "192.168.50.10", sport, 1883, start_us=offset_us)
        sess.handshake()
        sess.client_send(mqtt_connect(cid), delay_us=220_000)
        sess.server_send(mqtt_connack(0x00), delay_us=220_000)
        sess.client_send(mqtt_publish(topic, payload), delay_us=450_000)
        records.extend(sess.packets)
    write_pcap(path, records, linktype=1)


def generate_suspicious_mqtt(path: Path) -> None:
    records: list[tuple[int, int, bytes]] = []

    # Session 1: external plaintext connect + '#' wildcard subscribe + door UNLOCKED command
    s1 = TcpSessionBuilder("192.168.50.130", "192.168.50.10", 51001, 1883, start_us=0)
    s1.handshake()
    s1.client_send(mqtt_connect("audit-probe"), delay_us=50_000)
    s1.server_send(mqtt_connack(0x00), delay_us=50_000)
    s1.client_send(mqtt_subscribe_wildcard(), delay_us=50_000)
    s1.client_send(mqtt_publish("smartcare/entree/door/cmd", "UNLOCKED"), delay_us=50_000)
    records.extend(s1.packets)

    # Sessions 2-8: seven failed login attempts (CONNACK 0x05 Not Authorized) within 2 seconds
    cur_us = 500_000
    for idx in range(7):
        s_auth = TcpSessionBuilder("192.168.50.130", "192.168.50.10", 51100 + idx, 1883, start_us=cur_us)
        s_auth.handshake()
        s_auth.client_send(mqtt_connect(f"bad-login-{idx}"), delay_us=20_000)
        s_auth.server_send(mqtt_connack(0x05), delay_us=20_000)
        records.extend(s_auth.packets)
        cur_us += 200_000

    write_pcap(path, records, linktype=1)


def generate_stealth_fdi_mqtt(path: Path) -> None:
    # Valid MQTT syntax from a sensor subnet address at normal cadence, with one poisoned reading.
    sess = TcpSessionBuilder("10.10.10.103", "192.168.50.10", 42150, 1883, start_us=0)
    sess.handshake()
    sess.client_send(mqtt_connect("smartcare-smoke-01"), delay_us=300_000)
    sess.server_send(mqtt_connack(0x00), delay_us=300_000)
    payloads = [
        '{"device_id":"smartcare-smoke-01","room":"cuisine","temperature_c":22.6,"smoke_ppm":3.1}',
        '{"device_id":"smartcare-smoke-01","room":"cuisine","temperature_c":94.5,"smoke_ppm":68.0}',
        '{"device_id":"smartcare-smoke-01","room":"cuisine","temperature_c":22.7,"smoke_ppm":3.0}',
    ]
    for item in payloads:
        sess.client_send(mqtt_publish("smartcare/cuisine/telemetry", item), delay_us=1_100_000)
    write_pcap(path, sess.packets, linktype=1)


def build_dot11_beacon(bssid_hex: str, ssid: str, channel: int) -> bytes:
    bssid = bytes.fromhex(bssid_hex.replace(":", ""))
    broadcast = b"\xff\xff\xff\xff\xff\xff"
    hdr = b"\x80\x00\x00\x00" + broadcast + bssid + bssid + b"\x00\x00"
    fixed = struct.pack("<QHH", 1_000_000, 100, 0x0411)
    ssid_bytes = ssid.encode("utf-8")
    ie_ssid = struct.pack("BB", 0, len(ssid_bytes)) + ssid_bytes
    ie_ds = struct.pack("BBB", 3, 1, channel)
    return hdr + fixed + ie_ssid + ie_ds


def build_dot11_deauth(src_hex: str, dst_hex: str, reason: int = 7) -> bytes:
    src = bytes.fromhex(src_hex.replace(":", ""))
    dst = bytes.fromhex(dst_hex.replace(":", ""))
    hdr = b"\xc0\x00\x00\x00" + dst + src + src + b"\x00\x00"
    return hdr + struct.pack("<H", reason)


def generate_wifi_management(path: Path) -> None:
    records: list[tuple[int, int, bytes]] = []
    cur_us = 0

    # Legitimate AP on channel 6 and second BSSID advertising the same SSID on channel 11
    for _ in range(3):
        records.append((BASE_TS, cur_us, build_dot11_beacon("aa:bb:cc:11:22:01", "SmartCare-IoT", 6)))
        cur_us += 50_000
        records.append((BASE_TS, cur_us, build_dot11_beacon("aa:bb:cc:99:88:77", "SmartCare-IoT", 11)))
        cur_us += 50_000

    # 12 Deauthentication frames from aa:bb:cc:99:88:77
    for _ in range(12):
        records.append((BASE_TS, cur_us, build_dot11_deauth("aa:bb:cc:99:88:77", "ff:ff:ff:ff:ff:ff")))
        cur_us += 10_000

    # LinkType 105 = DLT_IEEE802_11
    write_pcap(path, records, linktype=105)


if __name__ == "__main__":
    demo_dir = Path(__file__).resolve().parent
    generate_benign_mqtt(demo_dir / "mqtt-benign.pcap")
    generate_suspicious_mqtt(demo_dir / "mqtt-suspicious.pcap")
    generate_stealth_fdi_mqtt(demo_dir / "mqtt-fdi-stealth.pcap")
    generate_wifi_management(demo_dir / "wifi-management.pcap")
    print("Generated 4 deterministic PCAP fixtures in", demo_dir)
