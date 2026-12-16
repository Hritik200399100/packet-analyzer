#!/usr/bin/env python3
"""Scapy-based packet analyzer for authorized local lab traffic."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    from scapy.all import sniff, wrpcap, get_if_list, IP, IPv6, TCP, UDP, ICMP, ARP, DNS
except ImportError:
    print("[!] Scapy is missing. Install dependencies with: python3 -m pip install -r requirements.txt", file=sys.stderr)
    raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture and analyze packets on an interface you own or are authorized to monitor."
    )
    parser.add_argument("-i", "--interface", help="Interface to capture on, e.g. eth0 or lo")
    parser.add_argument("-t", "--duration", type=int, default=15, help="Capture duration in seconds (1-60; default: 15)")
    parser.add_argument("-c", "--count", type=int, default=200, help="Maximum packets to capture (1-1000; default: 200)")
    parser.add_argument("-f", "--filter", default="", help="Optional BPF capture filter, e.g. 'tcp port 80'")
    parser.add_argument("-o", "--output", type=Path, default=Path("reports"), help="Directory for exported reports")
    parser.add_argument("--list-interfaces", action="store_true", help="List available capture interfaces and exit")
    return parser


def packet_protocol(packet) -> str:
    if ARP in packet:
        return "ARP"
    if IP in packet:
        if TCP in packet:
            return "TCP"
        if UDP in packet:
            if DNS in packet:
                return "DNS"
            return "UDP"
        if ICMP in packet:
            return "ICMP"
        return "IPv4"
    if IPv6 in packet:
        if TCP in packet:
            return "TCP"
        if UDP in packet:
            if DNS in packet:
                return "DNS"
            return "UDP"
        return "IPv6"
    return "Other"


def packet_row(packet, index: int) -> dict:
    src = dst = "-"
    src_port = dst_port = ""
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst
    elif ARP in packet:
        src, dst = packet[ARP].psrc, packet[ARP].pdst

    if TCP in packet:
        src_port, dst_port = int(packet[TCP].sport), int(packet[TCP].dport)
    elif UDP in packet:
        src_port, dst_port = int(packet[UDP].sport), int(packet[UDP].dport)

    return {
        "index": index,
        "timestamp_utc": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat(),
        "protocol": packet_protocol(packet),
        "source": src,
        "source_port": src_port,
        "destination": dst,
        "destination_port": dst_port,
        "length_bytes": len(packet),
    }


def summarize_sessions(rows: list[dict]) -> list[dict]:
    sessions = {}
    for row in rows:
        proto = row["protocol"]
        if proto not in ("TCP", "UDP"):
            continue
        a = (row["source"], row["source_port"])
        b = (row["destination"], row["destination_port"])
        left, right = sorted((a, b))
        key = (proto, left, right)
        if key not in sessions:
            sessions[key] = {
                "protocol": proto,
                "endpoint_a": f"{left[0]}:{left[1]}",
                "endpoint_b": f"{right[0]}:{right[1]}",
                "packets": 0,
                "total_bytes": 0,
            }
        sessions[key]["packets"] += 1
        sessions[key]["total_bytes"] += row["length_bytes"]
    return sorted(sessions.values(), key=lambda item: (-item["packets"], item["protocol"]))


def analyze_packets(packets) -> tuple[list[dict], dict]:
    rows = [packet_row(packet, index) for index, packet in enumerate(packets, start=1)]
    counts = Counter(row["protocol"] for row in rows)
    summary = {
        "packet_count": len(rows),
        "total_bytes": sum(row["length_bytes"] for row in rows),
        "protocol_counts": dict(sorted(counts.items())),
        "sessions": summarize_sessions(rows),
    }
    return rows, summary


def export_results(packets, rows: list[dict], summary: dict, output_dir: Path) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = output_dir / f"capture-{stamp}"
    json_path = base.with_suffix(".json")
    csv_path = base.with_suffix(".csv")
    pcap_path = base.with_suffix(".pcap")

    report = {
        "tool": "Scapy Packet Analyzer",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "packets": rows,
    }
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    fields = ["index", "timestamp_utc", "protocol", "source", "source_port",
              "destination", "destination_port", "length_bytes"]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    if packets:
        wrpcap(str(pcap_path), packets)
    return {"json": json_path, "csv": csv_path, "pcap": pcap_path if packets else None}


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_interfaces:
        print("Available interfaces:")
        for interface in get_if_list():
            print(f" - {interface}")
        return 0

    if not args.interface:
        parser.error("provide --interface, or use --list-interfaces")
    if not 1 <= args.duration <= 60:
        parser.error("--duration must be between 1 and 60 seconds")
    if not 1 <= args.count <= 1000:
        parser.error("--count must be between 1 and 1000")

    print("[!] Capture only traffic on systems/networks you own or have explicit permission to monitor.")
    print(f"[*] Interface: {args.interface}")
    print(f"[*] Duration: {args.duration}s | Packet limit: {args.count}")
    print(f"[*] BPF filter: {args.filter or '(none)'}")
    try:
        packets = sniff(
            iface=args.interface,
            filter=args.filter or None,
            timeout=args.duration,
            count=args.count,
            store=True,
        )
    except (PermissionError, OSError, ValueError) as exc:
        print(f"[!] Capture failed: {exc}", file=sys.stderr)
        print("[!] On Kali, try running with sudo if packet-capture permissions are required.", file=sys.stderr)
        return 1

    rows, summary = analyze_packets(packets)
    paths = export_results(packets, rows, summary, args.output)
    print(f"\n[+] Capture complete: {summary['packet_count']} packet(s), {summary['total_bytes']} bytes.")
    print("[+] Protocol counts:")
    for protocol, count in summary["protocol_counts"].items():
        print(f"    {protocol}: {count}")
    print(f"[+] JSON report: {paths['json']}")
    print(f"[+] CSV report:  {paths['csv']}")
    if paths["pcap"]:
        print(f"[+] PCAP file:   {paths['pcap']}")
    else:
        print("[!] No packets captured; no PCAP file was written.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
