#!/usr/bin/env python3
"""Offline IEEE 802.11 management-frame analyzer for PCAP captures.

Flags two Layer-2 patterns:
- Deauthentication bursts (>= 10 frames from the same source MAC in the capture)
- A single SSID advertised by more than one BSSID across beacons (multi-AP / rogue-AP check)
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os

from scapy.all import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, PcapReader


def analyze_pcap(pcap_path: str, alert_log: str = "") -> dict:
    total_frames = 0
    deauth_by_src: Counter[str] = Counter()
    disas_by_src: Counter[str] = Counter()
    ssid_bssids: dict[str, set[str]] = defaultdict(set)
    ssid_channels: dict[str, set[int]] = defaultdict(set)

    with PcapReader(pcap_path) as pcap:
        for pkt in pcap:
            if not pkt.haslayer(Dot11):
                continue
            total_frames += 1
            dot11 = pkt[Dot11]
            src = (dot11.addr2 or "unknown").lower()
            bssid = (dot11.addr3 or "unknown").lower()

            if pkt.haslayer(Dot11Deauth):
                deauth_by_src[src] += 1
            elif pkt.haslayer(Dot11Disas):
                disas_by_src[src] += 1
            elif pkt.haslayer(Dot11Beacon):
                elt = pkt.getlayer(Dot11Elt)
                ssid = ""
                channel = None
                while elt is not None:
                    if elt.ID == 0:
                        ssid = elt.info.decode("utf-8", errors="ignore")
                    elif elt.ID == 3 and len(elt.info) >= 1:
                        channel = int(elt.info[0])
                    elt = elt.payload.getlayer(Dot11Elt)
                if ssid:
                    ssid_bssids[ssid].add(bssid)
                    if channel is not None:
                        ssid_channels[ssid].add(channel)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings = []

    for src, count in deauth_by_src.items():
        if count >= 10:
            findings.append({
                "timestamp": now_iso,
                "engine": "SmartCare-80211-Wireless-Forensics",
                "severity": "CRITICAL",
                "category": "ieee80211_deauth_anomaly",
                "source_mac": src,
                "frame_count": count,
                "detail": f"Elevated 802.11 Deauthentication count ({count} frames from {src})",
            })

    for ssid, bssids in ssid_bssids.items():
        if len(bssids) > 1:
            findings.append({
                "timestamp": now_iso,
                "engine": "SmartCare-80211-Wireless-Forensics",
                "severity": "HIGH",
                "category": "ieee80211_multi_bssid_rogue_ap_indicator",
                "ssid": ssid,
                "bssids": sorted(bssids),
                "channels": sorted(ssid_channels[ssid]),
                "detail": f"SSID '{ssid}' advertised by multiple BSSIDs {sorted(bssids)} on channels {sorted(ssid_channels[ssid])}",
            })

    summary = {
        "pcap_file": os.path.basename(pcap_path),
        "total_80211_frames": total_frames,
        "total_deauth_frames": sum(deauth_by_src.values()),
        "total_disassoc_frames": sum(disas_by_src.values()),
        "observed_ssids": {k: sorted(v) for k, v in ssid_bssids.items()},
        "anomalies_detected": findings,
    }

    if alert_log and findings:
        os.makedirs(os.path.dirname(alert_log), exist_ok=True)
        with open(alert_log, "a", encoding="utf-8") as f:
            for item in findings:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect an 802.11 PCAP for Deauth bursts and multi-BSSID SSIDs")
    parser.add_argument("pcap", help="Path to an 802.11 .pcap file")
    parser.add_argument("--alert-log", default="", help="Optional JSONL path to append findings")
    args = parser.parse_args()
    summary = analyze_pcap(args.pcap, args.alert_log)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
