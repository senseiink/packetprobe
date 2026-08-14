#!/usr/bin/env python3
"""PacketProbe — a real-time network traffic analyzer built with Scapy.

PacketProbe inspects live traffic on a network interface, breaks it down by
protocol and endpoint, and exports the session as CSV, JSON, or PCAP for
further analysis in tools like Wireshark.

Usage:
    python packetprobe.py -i eth0
    python packetprobe.py -i wlan0 --tcp --src 192.168.1.10
    python packetprobe.py --demo          # offline synthetic capture
"""

import argparse
import csv
import json
import signal
import sys
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import sniff, wrpcap
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import Ether
except ImportError:
    sys.exit("Scapy is required. Install it with: pip install scapy")


# ---------------------------------------------------------------------------
# Terminal styling (auto-disabled when not a TTY or when --no-color is set)
# ---------------------------------------------------------------------------

class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def paint(self, text, code):
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text):
        return self.paint(text, "1")

    def red(self, text):
        return self.paint(text, "31")

    def green(self, text):
        return self.paint(text, "32")

    def yellow(self, text):
        return self.paint(text, "33")

    def cyan(self, text):
        return self.paint(text, "36")

    def magenta(self, text):
        return self.paint(text, "35")


# ---------------------------------------------------------------------------
# Analysis engine
# ---------------------------------------------------------------------------

class PacketProbe:
    """Captures packets, applies filters, and aggregates session statistics."""

    PROTOCOL_TAGS = {
        "TCP": ("31", "TCP"),
        "UDP": ("34", "UDP"),
        "ICMP": ("36", "ICMP"),
        "OTHER": ("33", "OTHER"),
    }

    def __init__(self, interface, count, filters, prefix, palette, verbose):
        self.interface = interface
        self.count = count
        self.filters = filters
        self.prefix = prefix
        self.palette = palette
        self.verbose = verbose

        self.rows = []
        self.captured = []
        self.bytes_seen = 0
        self.started_at = None
        self.finished_at = None
        self.protocols = Counter()
        self.sources = Counter()
        self.destinations = Counter()
        self.endpoints = Counter()
        self.services = Counter()
        self.ports = Counter()
        self.tcp_flags = Counter()

    # -- capture -----------------------------------------------------------

    def start(self):
        self.started_at = datetime.now()
        sniff(
            iface=self.interface,
            prn=self._handle,
            store=False,
            count=self.count,
        )

    def run_demo(self, total=500):
        """Feed synthetic packets through the same pipeline, offline."""
        self.started_at = datetime.now()
        from scapy.all import IP, TCP, UDP, ICMP, Ether
        import random

        network = "192.168.1."
        for _ in range(total):
            src_host = f"{network}{random.randint(2, 254)}"
            dst_host = "8.8.8.8" if random.random() < 0.5 else f"{network}{random.randint(2, 254)}"
            kind = random.randint(0, 9)
            if kind < 5:
                pkt = Ether() / IP(src=src_host, dst=dst_host) / TCP(
                    sport=random.choice([22, 53, 80, 443, 1024, 5555]),
                    dport=random.randint(1, 65535),
                    flags=random.choice(["S", "A", "P", "F"]),
                )
            elif kind < 8:
                pkt = Ether() / IP(src=src_host, dst=dst_host) / UDP(
                    sport=random.randint(1024, 65535),
                    dport=random.choice([53, 123, 161, 1900]),
                )
            else:
                pkt = Ether() / IP(src=src_host, dst=dst_host) / ICMP()
            self._handle(pkt)
        self.finished_at = datetime.now()

    # -- pipeline ----------------------------------------------------------

    def _handle(self, packet):
        if IP not in packet:
            return

        entry = self._extract(packet)
        if entry is None:
            return

        self.captured.append(packet)
        self.rows.append(entry)

        protocol = entry["protocol"]
        self.protocols[protocol] += 1
        self.sources[entry["src"]] += 1
        self.destinations[entry["dst"]] += 1
        self.endpoints[(entry["src"], entry["dst"])] += 1
        self.bytes_seen += entry["length"]
        self.services[entry["service"]] += 1
        self.ports[entry["dport"]] += 1
        if entry.get("flags"):
            self.tcp_flags[entry["flags"]] += 1

        if self.verbose:
            print(self._format_entry(entry))

    def _extract(self, packet):
        """Pull the fields of interest from a packet or return None if it
        does not satisfy the active filters."""
        src = packet[IP].src
        dst = packet[IP].dst

        protocol = "OTHER"
        sport = dport = None
        flags = ""

        if TCP in packet:
            protocol, sport, dport = "TCP", packet[TCP].sport, packet[TCP].dport
            flags = str(packet[TCP].flags)
        elif UDP in packet:
            protocol, sport, dport = "UDP", packet[UDP].sport, packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"

        if self.filters.protocol and protocol not in self.filters.protocol:
            return None
        if self.filters.src and src != self.filters.src:
            return None
        if self.filters.dst and dst != self.filters.dst:
            return None
        if self.filters.dport and dport != self.filters.dport:
            return None
        if self.filters.srcport and sport != self.filters.srcport:
            return None

        return {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src": src,
            "dst": dst,
            "protocol": protocol,
            "sport": sport or "",
            "dport": dport or "",
            "service": self._service_for(dport) if dport else "N/A",
            "length": len(packet),
            "flags": flags,
        }

    @staticmethod
    def _service_for(port):
        try:
            return socket_getservbyport(port)
        except Exception:
            return "Unknown"

    # -- formatting ---------------------------------------------------------

    def _format_entry(self, entry):
        tag = self.PROTOCOL_TAGS.get(entry["protocol"], self.PROTOCOL_TAGS["OTHER"])
        proto = self.palette.paint(tag[1], tag[0])
        line = (
            f"{entry['src']}:{entry['sport']} -> {entry['dst']}:{entry['dport']} "
            f"[{proto}] len={entry['length']}"
        )
        if entry["flags"]:
            line += f" flags={entry['flags']}"
        return line

    def _protocol_breakdown(self):
        total = max(sum(self.protocols.values()), 1)
        lines = []
        for protocol, tag in sorted(self.PROTOCOL_TAGS.items()):
            count = self.protocols[protocol]
            share = count / total * 100
            bar = "#" * int(share / 2)
            lines.append(
                f"  {self.palette.paint(tag[1], tag[0]):<5} {count:>6}  "
                f"{share:5.1f}%  {bar}"
            )
        return "\n".join(lines)

    def _top(self, counter, limit=5, transform=None):
        lines = []
        for item, count in counter.most_common(limit):
            label = transform(item) if transform else str(item)
            lines.append(f"  {label:<32} {count:>6}")
        return "\n".join(lines) if lines else "  (none)"

    def report(self):
        self.finished_at = datetime.now()
        duration = (self.finished_at - self.started_at).total_seconds() if self.started_at else 0
        total = len(self.rows)

        p = self.palette
        out = [
            "",
            p.bold("=" * 52),
            p.bold("   PacketProbe — Session Summary"),
            p.bold("=" * 52),
            f"  Captured packets     : {total}",
            f"  Bytes inspected      : {self.bytes_seen:,}",
            f"  Duration             : {duration:.1f}s",
            "",
            p.bold("  Protocol breakdown"),
            self._protocol_breakdown(),
            "",
            p.bold("  Top source hosts"),
            self._top(self.sources),
            "",
            p.bold("  Top destination hosts"),
            self._top(self.destinations),
            "",
            p.bold("  Top endpoints (src -> dst)"),
            self._top(self.endpoints, 5, transform=lambda e: f"{e[0]} -> {e[1]}"),
            "",
            p.bold("  Top destination ports"),
            self._top(
                self.ports,
                5,
                transform=lambda port: f"{port} ({self._service_for(port)})" if port else "N/A",
            ),
            p.bold("=" * 52),
            "",
        ]
        print("\n".join(out))

    # -- export -------------------------------------------------------------

    def export(self):
        written = []
        if self.rows:
            csv_path = f"{self.prefix}.csv"
            with open(csv_path, "w", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(self.rows[0].keys()))
                writer.writeheader()
                writer.writerows(self.rows)
            written.append(csv_path)

            json_path = f"{self.prefix}.json"
            with open(json_path, "w") as fh:
                json.dump(
                    {"session": self._session_meta(), "packets": self.rows},
                    fh,
                    indent=2,
                )
            written.append(json_path)

        if self.captured:
            pcap_path = f"{self.prefix}.pcap"
            wrpcap(pcap_path, self.captured)
            written.append(pcap_path)

        if written:
            print("  Exported:")
            for path in written:
                print(f"    - {path}")
        else:
            print("  No packets matched the filters; nothing exported.")

    def _session_meta(self):
        return {
            "interface": self.interface,
            "started": self.started_at.isoformat() if self.started_at else None,
            "finished": self.finished_at.isoformat() if self.finished_at else None,
            "packets": len(self.rows),
            "bytes": self.bytes_seen,
            "protocols": dict(self.protocols),
        }


# ---------------------------------------------------------------------------
# Small indirection so the module imports without a socket name clash
# ---------------------------------------------------------------------------

import socket as _socket


def socket_getservbyport(port):
    return _socket.getservbyport(port)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class Filters:
    def __init__(self):
        self.protocol = None
        self.src = None
        self.dst = None
        self.dport = None
        self.srcport = None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="packetprobe",
        description="Real-time network traffic analyzer with CSV/JSON/PCAP export.",
        epilog="Example: python packetprobe.py -i eth0 --tcp --count 200",
    )
    parser.add_argument("-i", "--interface", help="network interface to listen on (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = unlimited)")
    parser.add_argument("--tcp", action="store_true", help="only TCP traffic")
    parser.add_argument("--udp", action="store_true", help="only UDP traffic")
    parser.add_argument("--icmp", action="store_true", help="only ICMP traffic")
    parser.add_argument("--src", help="only traffic from this source IP")
    parser.add_argument("--dst", help="only traffic to this destination IP")
    parser.add_argument("--dport", type=int, help="only traffic to this destination port")
    parser.add_argument("--srcport", type=int, help="only traffic from this source port")
    parser.add_argument("-o", "--out", default="capture", help="output file prefix (default: capture)")
    parser.add_argument("-v", "--verbose", action="store_true", help="print each matching packet")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("--demo", action="store_true", help="run a synthetic offline capture")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    palette = Palette(enabled=not args.no_color and sys.stdout.isatty())

    filters = Filters()
    for flag in ("tcp", "udp", "icmp"):
        if getattr(args, flag):
            filters.protocol = flag.upper()

    if args.tcp + args.udp + args.icmp > 1:
        sys.exit("Choose at most one protocol filter (--tcp, --udp, --icmp).")

    filters.src = args.src
    filters.dst = args.dst
    filters.dport = args.dport
    filters.srcport = args.srcport

    probe = PacketProbe(args.interface, args.count, filters, args.out, palette, args.verbose)

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop)

    try:
        if args.demo:
            print(palette.bold("PacketProbe - synthetic demo capture"))
            probe.run_demo()
        else:
            if not args.interface:
                sys.exit("Specify an interface with -i (or use --demo to try offline).")
            print(palette.bold(f"PacketProbe - listening on {args.interface} (Ctrl+C to stop)"))
            probe.start()
    except KeyboardInterrupt:
        pass

    probe.report()
    probe.export()

    return 0


if __name__ == "__main__":
    sys.exit(main())
