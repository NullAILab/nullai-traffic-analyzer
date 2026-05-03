"""
analyzer.py — Network traffic analyser library.

Two modes:
  1. Live capture  — uses Scapy's sniff() to capture packets in real-time
  2. PCAP analysis — reads an existing .pcap / .pcapng file with Scapy/dpkt

Extracts and summarises:
  - IP conversation pairs (src ↔ dst) with packet/byte counts
  - Protocol distribution (TCP, UDP, ICMP, ARP, DNS, HTTP, ...)
  - Top talkers by bytes sent
  - DNS queries observed
  - HTTP host + method pairs observed
  - Port scan heuristic (many ports hit from one source)

Requirements:
    pip install scapy

For live capture you also need:
  - Linux/macOS: run as root or with CAP_NET_RAW
  - Windows: Npcap (https://npcap.com/) installed
"""

from __future__ import annotations

import collections
import os
import sys
from dataclasses import dataclass, field
from typing import Optional

try:
    from scapy.all import (
        rdpcap, sniff,
        IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR,
        Raw, Ether,
    )
    from scapy.layers.http import HTTPRequest
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ConvKey:
    """Canonical (src, dst, proto) conversation identifier."""
    src: str
    dst: str
    proto: str

    def __hash__(self) -> int:
        # Normalise direction so A→B == B→A
        pair = tuple(sorted([self.src, self.dst]))
        return hash(pair + (self.proto,))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ConvKey):
            return NotImplemented
        return hash(self) == hash(other)


@dataclass
class ConvStats:
    packets: int = 0
    bytes: int = 0


@dataclass
class AnalysisResult:
    total_packets: int = 0
    total_bytes: int = 0
    protocol_counts: dict[str, int] = field(default_factory=dict)
    conversations: dict[str, ConvStats] = field(default_factory=dict)
    top_talkers: list[tuple[str, int]] = field(default_factory=list)   # (ip, bytes)
    dns_queries: list[str] = field(default_factory=list)
    http_requests: list[str] = field(default_factory=list)          # "METHOD host/path"
    port_scan_suspects: list[str] = field(default_factory=list)     # "src → dst (N ports)"
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Packet processing
# ---------------------------------------------------------------------------

class PacketProcessor:
    """Stateful processor that ingests Scapy packets and accumulates stats."""

    def __init__(self, port_scan_threshold: int = 20) -> None:
        self._threshold = port_scan_threshold
        self._total_pkts   = 0
        self._total_bytes  = 0
        self._proto_counts: dict[str, int] = collections.defaultdict(int)
        self._convs:        dict[ConvKey, ConvStats] = collections.defaultdict(ConvStats)
        self._talker_bytes: dict[str, int] = collections.defaultdict(int)
        self._dns_queries:  list[str] = []
        self._http_req:     list[str] = []
        # port scan detection: src_ip → {dst_ip: set of dst ports}
        self._dst_ports: dict[str, dict[str, set]] = collections.defaultdict(
            lambda: collections.defaultdict(set)
        )

    def feed(self, pkt) -> None:
        pkt_len = len(pkt)
        self._total_pkts  += 1
        self._total_bytes += pkt_len

        # Determine IP layer
        src = dst = proto = None

        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst = ip.src, ip.dst
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            src, dst = ip.src, ip.dst

        # Protocol classification
        if pkt.haslayer(TCP):
            proto = "TCP"
            if src:
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                self._dst_ports[src][dst].add(dport)
        elif pkt.haslayer(UDP):
            proto = "UDP"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
        elif pkt.haslayer(ARP):
            proto = "ARP"
            src = pkt[ARP].psrc
            dst = pkt[ARP].pdst
        else:
            proto = "OTHER"

        if proto:
            self._proto_counts[proto] += 1

        if src and dst:
            key = ConvKey(src, dst, proto or "OTHER")
            self._convs[key].packets += 1
            self._convs[key].bytes   += pkt_len
            self._talker_bytes[src]  += pkt_len

        # DNS query extraction
        if pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
                if qname:
                    self._dns_queries.append(qname)
            except Exception:
                pass

        # HTTP request extraction (Scapy HTTP layer — plain HTTP only)
        try:
            if pkt.haslayer(HTTPRequest):
                req = pkt[HTTPRequest]
                method = req.Method.decode(errors="replace") if req.Method else "?"
                host   = req.Host.decode(errors="replace")   if req.Host   else "?"
                path   = req.Path.decode(errors="replace")   if req.Path   else "/"
                self._http_req.append(f"{method} {host}{path}")
        except Exception:
            pass

    def result(self, top_n: int = 10) -> AnalysisResult:
        r = AnalysisResult(
            total_packets = self._total_pkts,
            total_bytes   = self._total_bytes,
            protocol_counts = dict(self._proto_counts),
        )

        # Conversations
        for key, stats in self._convs.items():
            label = f"{key.src} ↔ {key.dst} ({key.proto})"
            r.conversations[label] = stats

        # Top talkers
        r.top_talkers = sorted(
            self._talker_bytes.items(), key=lambda x: x[1], reverse=True
        )[:top_n]

        # DNS queries (deduplicated, preserving order)
        seen: set[str] = set()
        for q in self._dns_queries:
            if q not in seen:
                seen.add(q)
                r.dns_queries.append(q)

        # HTTP requests (capped)
        r.http_requests = list(dict.fromkeys(self._http_req))[:top_n * 5]

        # Port scan suspects
        for src_ip, dst_map in self._dst_ports.items():
            for dst_ip, ports in dst_map.items():
                if len(ports) >= self._threshold:
                    r.port_scan_suspects.append(
                        f"{src_ip} → {dst_ip}  ({len(ports)} distinct ports)"
                    )

        return r


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyse_pcap(path: str, top_n: int = 10,
                 port_scan_threshold: int = 20) -> AnalysisResult:
    """
    Read a .pcap / .pcapng file and return an AnalysisResult.

    Args:
        path:                   Path to PCAP file.
        top_n:                  Number of top talkers / requests to keep.
        port_scan_threshold:    Ports per (src,dst) pair that triggers suspect flag.
    """
    if not _SCAPY_AVAILABLE:
        r = AnalysisResult()
        r.errors.append("scapy not installed (pip install scapy)")
        return r

    processor = PacketProcessor(port_scan_threshold)
    try:
        packets = rdpcap(path)
        for pkt in packets:
            processor.feed(pkt)
    except Exception as exc:
        r = processor.result(top_n)
        r.errors.append(str(exc))
        return r

    return processor.result(top_n)


def live_capture(interface: str, count: int = 0, timeout: Optional[int] = None,
                 bpf_filter: str = "", top_n: int = 10,
                 port_scan_threshold: int = 20,
                 on_packet=None) -> AnalysisResult:
    """
    Capture packets live on *interface* and return an AnalysisResult.

    Args:
        interface:           Network interface name (e.g. "eth0", "en0").
        count:               Stop after this many packets (0 = unlimited).
        timeout:             Stop after this many seconds (None = unlimited).
        bpf_filter:          BPF filter string (e.g. "tcp port 80").
        top_n:               Top talker list size.
        port_scan_threshold: Port scan detection threshold.
        on_packet:           Optional callback(pkt) fired for each captured packet.

    Requires root / CAP_NET_RAW (Linux/macOS) or Npcap (Windows).
    """
    if not _SCAPY_AVAILABLE:
        r = AnalysisResult()
        r.errors.append("scapy not installed (pip install scapy)")
        return r

    processor = PacketProcessor(port_scan_threshold)

    def _handler(pkt) -> None:
        processor.feed(pkt)
        if on_packet:
            on_packet(pkt)

    kwargs: dict = {"prn": _handler, "store": False}
    if interface:
        kwargs["iface"] = interface
    if count > 0:
        kwargs["count"] = count
    if timeout:
        kwargs["timeout"] = timeout
    if bpf_filter:
        kwargs["filter"] = bpf_filter

    try:
        sniff(**kwargs)
    except PermissionError:
        r = processor.result(top_n)
        r.errors.append("Permission denied — run as root or with CAP_NET_RAW")
        return r
    except Exception as exc:
        r = processor.result(top_n)
        r.errors.append(str(exc))
        return r

    return processor.result(top_n)
