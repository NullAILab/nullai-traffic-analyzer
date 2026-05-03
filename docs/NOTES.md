# Architecture Notes — Network Traffic Analyzer

## Scapy vs raw libpcap

We use Scapy rather than a ctypes-level libpcap binding because:
- It provides a high-level packet dissection layer for all common protocols
- `rdpcap()` handles PCAP and PCAPNG formats transparently
- `sniff()` wraps BPF filtering and cross-platform capture
- The HTTP layer (`scapy.layers.http`) gives us HTTP/1.x field access for free

Trade-off: Scapy is slower than raw dpkt for very large files (>1 GB). For
production analysis of large PCAPs you would use `dpkt` or `tshark -T json`.

## Stateful processor pattern

`PacketProcessor` is a stateful accumulator. Each call to `feed(pkt)` updates
in-memory counters. `result()` snapshots the accumulated state into a plain
`AnalysisResult` dataclass. This separation lets the same processor work
for both PCAP file reading and live capture — the caller controls the loop.

## Conversation normalisation

TCP conversation keys are normalised so A→B and B→A hash to the same key:

    pair = tuple(sorted([src, dst]))
    hash = hash(pair + (proto,))

This means a single bidirectional TCP session is counted as one conversation.

## Port scan heuristic

We track, per source IP per destination IP, the set of distinct destination
ports contacted. If the set size exceeds `port_scan_threshold` (default 20),
that source is flagged as a potential scanner. This is a simple but effective
heuristic — it catches nmap default scans, masscan blasts, and service
discovery tools.

False positives are possible for legitimate clients that make many outbound
connections (e.g. a browser pre-warming connections). Tuning the threshold
and filtering by protocol reduces noise.

## DNS / HTTP extraction

- DNS: every `DNSQR` (DNS Question Record) layer contains the queried name.
- HTTP: Scapy's `HTTPRequest` layer parses `Method`, `Host`, and `Path` from
  plaintext HTTP/1.x. Encrypted HTTPS traffic (TLS) is not decoded — that
  requires key material from the client.
