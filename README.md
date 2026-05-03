# Network Traffic Analyzer

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

> **Difficulty:** Beginner | **Language:** Python | **Requires:** Scapy

Packet capture and analysis tool. Reads PCAP/PCAPNG files or captures live traffic, then reports: protocol distribution, top talkers, DNS queries, HTTP requests, top conversations, and port-scan suspects. Built on Scapy — no raw libpcap bindings needed. Live capture requires root / CAP_NET_RAW (Linux/macOS) or Npcap (Windows).

---

## Project Structure

```
07-network-traffic-analyzer/
├── README.md
├── .gitignore
├── src/
│   ├── analyzer.py       ← Packet processor library
│   ├── main.py           ← CLI: pcap / live subcommands
│   └── requirements.txt
└── docs/
    └── NOTES.md
```

---

## Installation

```bash
cd src
pip install -r requirements.txt
```

**Linux/macOS live capture:**
```bash
sudo python main.py live --iface eth0 --count 500
```

**Windows live capture:** Install [Npcap](https://npcap.com/) first.

---

## Usage

```bash
# Analyse a PCAP file
python main.py pcap capture.pcap

# Show top 20 items
python main.py pcap capture.pcap --top 20

# JSON output (pipe to jq)
python main.py pcap capture.pcap --json | jq '.top_talkers'

# Live capture — 500 packets
sudo python main.py live --iface eth0 --count 500

# Live capture — 30 second window, DNS only
sudo python main.py live --iface en0 --timeout 30 --filter "port 53"

# Verbose: print each packet summary live
sudo python main.py live --iface eth0 --count 100 -v
```

**Example output:**
```
────────────────────── SUMMARY ──────────────────────
  Total packets : 12,483
  Total bytes   : 14.2 MB

────────────── PROTOCOL BREAKDOWN ───────────────────
  TCP           8,901  ( 71.3%)
  UDP           2,940  ( 23.6%)
  ICMP            512  (  4.1%)

─────────────────── TOP TALKERS ─────────────────────
  192.168.1.105                        8.9 MB
  8.8.8.8                              3.1 MB

─────────────── DNS QUERIES (unique) ─────────────────
  api.github.com
  accounts.google.com
  ...

────────────── PORT SCAN SUSPECTS ───────────────────
  [!] 10.0.0.15 → 10.0.0.1  (247 distinct ports)
```

---

## Detection Coverage

| Feature | Description |
|---------|------------|
| Protocol distribution | TCP / UDP / ICMP / ARP / OTHER breakdown |
| Top talkers | IPs ranked by bytes sent |
| Conversations | Bidirectional IP pair + protocol with packet/byte counts |
| DNS queries | Unique hostnames queried (from DNS question records) |
| HTTP requests | Plain HTTP method + host + path (encrypted HTTPS is not decoded) |
| Port scan detection | Flags source IPs that hit N+ distinct ports on a single destination |

---

---

## Challenges & Extensions

- Add **anomaly detection** — flag unusual packet sizes or TTL values
- Add **GeoIP lookup** for top talkers using `geoip2` + MaxMind database
- Add **TLS SNI extraction** — get the hostname from TLS Client Hello even without decryption
- Build a **real-time dashboard** with `rich` or `curses`
- Add **flow export** in NetFlow v9 or IPFIX format

---

## References

- [Scapy documentation](https://scapy.readthedocs.io/)
- [Wireshark — PCAP file format](https://wiki.wireshark.org/Development/LibpcapFileFormat)
- [BPF filter syntax](https://biot.com/capstats/bpf.html)
- MITRE ATT&CK: [T1040 — Network Sniffing](https://attack.mitre.org/techniques/T1040/)

---

