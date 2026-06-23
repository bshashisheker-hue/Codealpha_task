# 🔍 Network Packet Sniffer
### Cybersecurity Internship Tool — Python/Scapy

---

## Features

| Feature | Description |
|---|---|
| **Multi-Protocol** | TCP, UDP, ICMP, DNS, ARP, HTTP |
| **Threat Detection** | SYN scans, suspicious ports, plaintext Telnet, payload keywords |
| **PCAP Support** | Save live captures; analyze existing `.pcap` files |
| **JSON Reports** | Structured summaries for further analysis |
| **BPF Filters** | Standard Berkeley Packet Filter expressions |
| **Text Logging** | Append-safe log files |
| **Live Statistics** | Protocol breakdown, top IPs, ports, DNS queries |
| **Color Output** | Terminal color-coded by protocol |

---

## Setup

```bash
# 1. Install dependencies
pip install scapy colorama

# 2. (Linux/macOS) You need root for raw socket access
sudo python packet_sniffer.py
```

> **Windows**: Run terminal as Administrator. Npcap must be installed.  
> Download: https://npcap.com/#download

---

## Usage

```bash
# Capture all traffic (unlimited)
sudo python packet_sniffer.py

# Capture on a specific interface
sudo python packet_sniffer.py -i eth0

# Capture only 100 packets
sudo python packet_sniffer.py -c 100

# Filter: HTTP traffic only
sudo python packet_sniffer.py -f "tcp port 80"

# Filter: DNS queries only
sudo python packet_sniffer.py -f "udp port 53"

# Filter: traffic to/from a specific host
sudo python packet_sniffer.py -f "host 192.168.1.1"

# Save to PCAP file (open in Wireshark)
sudo python packet_sniffer.py --pcap capture.pcap

# Log to text file + save JSON report
sudo python packet_sniffer.py --log session.log --report report.json

# Show raw payload previews
sudo python packet_sniffer.py --payload

# Analyze an existing PCAP file (no sudo needed)
python packet_sniffer.py --read capture.pcap

# List available network interfaces
python packet_sniffer.py --list-ifaces
```

---

## BPF Filter Examples

```
tcp                         # All TCP
udp                         # All UDP
icmp                        # All ICMP/ping
tcp port 443                # HTTPS
tcp port 22                 # SSH
host 8.8.8.8                # Traffic to/from Google DNS
net 192.168.1.0/24          # Entire subnet
not port 22                 # Exclude SSH
tcp and port 80 or port 443 # HTTP + HTTPS
```

---

## Output Guide

```
12:34:56.789  TCP   192.168.1.5:52341 → 142.250.80.46:443 [HTTPS]  [PA]  1420 B
              │     │                   │                            │     │
              │     Protocol            Destination                  Flag  Size
              Timestamp                                              PA = Push+Ack
```

**TCP Flags:** `S`=SYN, `A`=ACK, `F`=FIN, `R`=RST, `P`=PSH, `U`=URG

---

## Threat Detection Rules

| Alert | Trigger |
|---|---|
| **SYN Scan** | TCP packet with SYN-only flag |
| **Suspicious Port** | Traffic on ports 4444, 6666, 31337, etc. |
| **Telnet** | Any TCP traffic on port 23 |
| **Payload Keyword** | `cmd.exe`, `/bin/sh`, `password`, `eval(` in raw payload |

---

## Project Structure

```
packet_capture/
├── packet_sniffer.py   # Main program
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

---

## Learning Points (for Internship)

- **Scapy** dissects raw packets into layers (Ether → IP → TCP → Payload)
- **BPF filters** run in kernel space — efficient even at high traffic rates
- **PCAP format** is the universal standard (Wireshark, tcpdump, Zeek all use it)
- **ARP table** tracks IP→MAC mappings; anomalies indicate ARP spoofing
- **DNS monitoring** reveals what hosts your machine is communicating with
- **SYN-only packets** without completing the handshake indicate port scanning
