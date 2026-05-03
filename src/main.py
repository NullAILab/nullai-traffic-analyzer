"""
main.py — Network Traffic Analyzer CLI

Subcommands:
    pcap  <file>       Analyse an existing PCAP/PCAPNG file
    live  [options]    Capture traffic live on a network interface

Options for both:
    --top <n>           Show top N talkers/requests (default: 10)
    --scan-thresh <n>   Port scan detection threshold (default: 20)
    --json              Output as JSON

Options for live:
    --iface <name>      Interface (default: system default)
    --count <n>         Stop after N packets (default: 0 = unlimited)
    --timeout <sec>     Stop after N seconds
    --filter <bpf>      BPF filter (e.g. "tcp port 80")

Usage:
    python main.py pcap capture.pcap
    python main.py pcap capture.pcap --top 20 --json
    python main.py live --iface eth0 --count 500
    python main.py live --iface en0 --timeout 30 --filter "port 53"
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from analyzer import analyse_pcap, live_capture, AnalysisResult


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _sep(title: str = "", width: int = 60) -> str:
    if title:
        pad = (width - len(title) - 2) // 2
        return "─" * pad + f" {title} " + "─" * (width - pad - len(title) - 2)
    return "─" * width


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def render(r: AnalysisResult) -> None:
    print(f"\n{_sep('SUMMARY')}")
    print(f"  Total packets : {r.total_packets:,}")
    print(f"  Total bytes   : {_human_bytes(r.total_bytes)}")

    # Protocol breakdown
    if r.protocol_counts:
        print(f"\n{_sep('PROTOCOL BREAKDOWN')}")
        total = sum(r.protocol_counts.values())
        for proto, cnt in sorted(r.protocol_counts.items(), key=lambda x: -x[1]):
            pct = cnt / total * 100 if total else 0
            print(f"  {proto:<10} {cnt:>8,}  ({pct:>5.1f}%)")

    # Top talkers
    if r.top_talkers:
        print(f"\n{_sep('TOP TALKERS')}")
        for ip, byt in r.top_talkers:
            print(f"  {ip:<40} {_human_bytes(byt)}")

    # DNS queries
    if r.dns_queries:
        print(f"\n{_sep('DNS QUERIES (unique)')}")
        for q in r.dns_queries:
            print(f"  {q}")

    # HTTP requests
    if r.http_requests:
        print(f"\n{_sep('HTTP REQUESTS')}")
        for req in r.http_requests:
            print(f"  {req}")

    # Port scan suspects
    if r.port_scan_suspects:
        print(f"\n{_sep('PORT SCAN SUSPECTS')}")
        for s in r.port_scan_suspects:
            print(f"  [!] {s}")

    # Conversations (top 20)
    if r.conversations:
        print(f"\n{_sep('TOP 20 CONVERSATIONS')}")
        sorted_convs = sorted(
            r.conversations.items(), key=lambda x: -x[1].bytes
        )[:20]
        print(f"  {'Conversation':<55} {'Pkts':>8}  {'Bytes':>10}")
        print(f"  {'─'*55}  {'─'*8}  {'─'*10}")
        for label, stats in sorted_convs:
            print(f"  {label:<55} {stats.packets:>8,}  {_human_bytes(stats.bytes):>10}")

    # Errors
    if r.errors:
        print(f"\n{_sep('ERRORS')}")
        for e in r.errors:
            print(f"  [!] {e}", file=sys.stderr)

    print()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_pcap(args: argparse.Namespace) -> None:
    result = analyse_pcap(args.file,
                          top_n=args.top,
                          port_scan_threshold=args.scan_thresh)
    if args.json:
        print(json.dumps(asdict(result), default=str, indent=2))
    else:
        render(result)
    sys.exit(0 if not result.errors else 1)


def cmd_live(args: argparse.Namespace) -> None:
    print(f"[*] Starting capture on {args.iface or 'default interface'}...",
          flush=True)
    result = live_capture(
        interface=args.iface or "",
        count=args.count,
        timeout=args.timeout,
        bpf_filter=args.filter or "",
        top_n=args.top,
        port_scan_threshold=args.scan_thresh,
        on_packet=lambda p: print(f"  pkt: {p.summary()}", flush=True)
        if args.verbose else None,
    )
    if args.json:
        print(json.dumps(asdict(result), default=str, indent=2))
    else:
        render(result)
    sys.exit(0 if not result.errors else 1)


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="traffic-analyzer",
        description="Network traffic analyser — live capture or PCAP file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # Shared options
    p.add_argument("--top",         type=int, default=10,
                   help="Top N items to display (default: 10)")
    p.add_argument("--scan-thresh", type=int, default=20,
                   help="Port scan detection threshold (default: 20)")
    p.add_argument("--json",        action="store_true")

    sub = p.add_subparsers(dest="command", required=True)

    # pcap
    pc = sub.add_parser("pcap", help="Analyse a PCAP/PCAPNG file")
    pc.add_argument("file", help="Path to .pcap or .pcapng file")
    pc.set_defaults(func=cmd_pcap)

    # live
    lv = sub.add_parser("live", help="Live packet capture")
    lv.add_argument("--iface",   default="",  help="Interface name")
    lv.add_argument("--count",   type=int, default=0,
                    help="Stop after N packets (0 = unlimited)")
    lv.add_argument("--timeout", type=int, default=None,
                    help="Stop after N seconds")
    lv.add_argument("--filter",  default="",  help="BPF filter expression")
    lv.add_argument("-v", "--verbose", action="store_true",
                    help="Print each packet summary as captured")
    lv.set_defaults(func=cmd_live)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
