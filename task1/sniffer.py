import argparse
import json
from datetime import datetime
from typing import Iterable, Optional

try:
    from scapy.all import IP, TCP, UDP, Raw, sniff
except ImportError:
    IP = TCP = UDP = Raw = None
    sniff = None


def format_payload(packet) -> str:
    if Raw not in packet:
        return ""
    payload = bytes(packet[Raw].load)
    return payload[:300].decode("utf-8", errors="replace")


def summarize_packet(packet, index: int) -> dict:
    summary = {
        "index": index,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "source": "",
        "destination": "",
        "protocol": "OTHER",
        "source_port": None,
        "destination_port": None,
        "length": len(packet),
        "payload": "",
    }

    if IP in packet:
        summary["source"] = packet[IP].src
        summary["destination"] = packet[IP].dst

    if TCP in packet:
        summary["protocol"] = "TCP"
        summary["source_port"] = packet[TCP].sport
        summary["destination_port"] = packet[TCP].dport
    elif UDP in packet:
        summary["protocol"] = "UDP"
        summary["source_port"] = packet[UDP].sport
        summary["destination_port"] = packet[UDP].dport

    summary["payload"] = format_payload(packet)
    return summary


def print_summary(summary: dict) -> None:
    ports = ""
    if summary["source_port"] is not None:
        ports = f" {summary['source_port']}->{summary['destination_port']}"
    print(
        f"[{summary['index']}] {summary['timestamp']} "
        f"{summary['source']} -> {summary['destination']} "
        f"{summary['protocol']}{ports} ({summary['length']} bytes)"
    )
    if summary["payload"]:
        print(f"    Payload: {summary['payload']}")


def capture(interface: Optional[str], count: int, bpf_filter: Optional[str], json_output: bool) -> None:
    if sniff is None:
        raise RuntimeError("Scapy is not installed. Run: pip install -r requirements.txt")

    packet_count = 0

    def handle_packet(packet) -> None:
        nonlocal packet_count
        packet_count += 1
        summary = summarize_packet(packet, packet_count)
        if json_output:
            print(json.dumps(summary))
        else:
            print_summary(summary)

    print(
        f"Capturing on interface={interface or 'default'} "
        f"count={count or 'unlimited'} filter={bpf_filter or 'none'}"
    )
    sniff(
        iface=interface,
        prn=handle_packet,
        filter=bpf_filter,
        count=count,
        store=False,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Defensive packet capture utility using Scapy."
    )
    parser.add_argument("-i", "--interface", help="Network interface name")
    parser.add_argument("-c", "--count", type=int, default=20, help="Packets to capture")
    parser.add_argument("-f", "--filter", dest="bpf_filter", help="Berkeley packet filter")
    parser.add_argument("--json", action="store_true", help="Print one JSON record per packet")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.count < 0:
        raise SystemExit("--count must be zero or a positive integer")
    try:
        capture(args.interface, args.count, args.bpf_filter, args.json)
    except PermissionError:
        raise SystemExit("Capture permission denied. Run from an Administrator terminal.")
    except RuntimeError as exc:
        raise SystemExit(str(exc))


if __name__ == "__main__":
    main()
