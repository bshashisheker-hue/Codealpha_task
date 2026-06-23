# 📖 Protocol Notes & Reference

This document supplements the main analyzer with in-depth notes on how each
captured protocol works at the byte level. Use it as a study companion when
reading NetScope's output.

---

## Ethernet Frame (IEEE 802.3)

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
├───────────────────────────────────────────────────────────────────┤
│                  Destination MAC (6 bytes)                        │
├───────────────────────────────────────────────────────────────────┤
│                     Source MAC (6 bytes)                          │
├───────────────────────┬───────────────────────────────────────────┤
│   EtherType (2 bytes) │             Payload (46–1500 B)           │
└───────────────────────┴───────────────────────────────────────────┘
```

| EtherType | Protocol |
|-----------|----------|
| 0x0800    | IPv4     |
| 0x0806    | ARP      |
| 0x86DD    | IPv6     |
| 0x8100    | 802.1Q VLAN tag |

**Key concepts:**
- MAC addresses are 48-bit hardware identifiers burned into NICs
- Broadcast address: `ff:ff:ff:ff:ff:ff` — delivered to all hosts on the segment
- Frames are limited to 1518 bytes (standard MTU = 1500 bytes payload)

---

## IPv4 Header (RFC 791)

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
├───────────────────────────────────────────────────────────────────┤
│ Ver │ IHL │    DSCP    │ECN│         Total Length                 │
├───────────────────────────────────────────────────────────────────┤
│        Identification         │Flags│    Fragment Offset          │
├───────────────────────────────────────────────────────────────────┤
│      TTL      │    Protocol   │         Header Checksum           │
├───────────────────────────────────────────────────────────────────┤
│                        Source IP Address                          │
├───────────────────────────────────────────────────────────────────┤
│                      Destination IP Address                       │
└───────────────────────────────────────────────────────────────────┘
```

**TTL (Time-To-Live):**
- Decremented by 1 at each router hop
- When it reaches 0, the router sends ICMP Type 11 (Time Exceeded) back to sender
- Typical starting values: 64 (Linux), 128 (Windows), 255 (some routers)
- **Traceroute** exploits TTL: sends probes with TTL=1, 2, 3... to map hops

**Protocol field → Layer 4:**
- 1 = ICMP, 6 = TCP, 17 = UDP, 89 = OSPF, 47 = GRE

---

## TCP Header (RFC 793)

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
├───────────────────────────────────────────────────────────────────┤
│           Source Port         │        Destination Port           │
├───────────────────────────────────────────────────────────────────┤
│                        Sequence Number                            │
├───────────────────────────────────────────────────────────────────┤
│                     Acknowledgment Number                         │
├───────────────────────────────────────────────────────────────────┤
│ Offset│Rsv│ C E U A P R S F │           Window Size              │
├───────────────────────────────────────────────────────────────────┤
│            Checksum           │          Urgent Pointer           │
└───────────────────────────────────────────────────────────────────┘
```

**TCP Flags (bits 8-13):**
| Flag | Bit  | Meaning |
|------|------|---------|
| FIN  | 0x01 | Finish — sender has no more data |
| SYN  | 0x02 | Synchronize sequence numbers |
| RST  | 0x04 | Reset connection (hard close) |
| PSH  | 0x08 | Push data to application immediately |
| ACK  | 0x10 | Acknowledgment field is valid |
| URG  | 0x20 | Urgent pointer is significant |
| ECE  | 0x40 | ECN Echo |
| CWR  | 0x80 | Congestion Window Reduced |

**Three-Way Handshake:**
```
Client                          Server
  │                               │
  │── SYN (seq=ISN_c) ───────────▶│
  │                               │
  │◀─ SYN-ACK (seq=ISN_s,        │
  │           ack=ISN_c+1) ───────│
  │                               │
  │── ACK (seq=ISN_c+1,           │
  │        ack=ISN_s+1) ─────────▶│
  │                               │
  │ ◀════ data flows both ways ══▶│
  │                               │
  │── FIN ──────────────────────▶ │  (4-way teardown)
  │◀─ ACK ─────────────────────── │
  │◀─ FIN ─────────────────────── │
  │── ACK ──────────────────────▶ │
```

**Port ranges:**
- 0–1023: Well-known (requires root to bind)
- 1024–49151: Registered
- 49152–65535: Dynamic/ephemeral (client-side source ports)

---

## UDP Header (RFC 768)

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
├───────────────────────────────────────────────────────────────────┤
│           Source Port         │        Destination Port           │
├───────────────────────────────────────────────────────────────────┤
│              Length           │           Checksum                │
├───────────────────────────────────────────────────────────────────┤
│                          Data ...                                 │
└───────────────────────────────────────────────────────────────────┘
```

**Why UDP instead of TCP?**
- No connection setup — lower latency
- No retransmission — application handles losses
- Good for: DNS, DHCP, streaming, VoIP, online games, NTP

---

## ICMP (RFC 792)

| Type | Code | Name |
|------|------|------|
| 0    | 0    | Echo Reply (ping response) |
| 3    | 0    | Destination Network Unreachable |
| 3    | 1    | Destination Host Unreachable |
| 3    | 3    | Destination Port Unreachable |
| 5    | 0    | Redirect (Network) |
| 8    | 0    | Echo Request (ping) |
| 11   | 0    | TTL Exceeded in Transit (traceroute) |
| 12   | 0    | Parameter Problem |

---

## ARP (RFC 826)

ARP is stateless and operates only within a broadcast domain (LAN). 

**ARP Spoofing / Poisoning:**
- An attacker sends gratuitous ARP replies: "I am 192.168.1.1, my MAC is attacker_MAC"
- Victims update their ARP cache → traffic flows through attacker (MITM)
- Defense: Dynamic ARP Inspection (DAI) on managed switches

---

## DNS (RFC 1035)

**Resolution flow:**
```
Browser → Stub Resolver → Recursive Resolver → Root NS → TLD NS → Authoritative NS
   ↑____________________________cached answer______________________________↓
```

**Common record types:**
| Type  | Purpose |
|-------|---------|
| A     | IPv4 address |
| AAAA  | IPv6 address |
| CNAME | Canonical name (alias) |
| MX    | Mail exchange |
| NS    | Name server |
| TXT   | Free text (SPF, DKIM, verification) |
| PTR   | Reverse DNS (IP → name) |
| SOA   | Start of Authority |

**Security concerns:**
- DNS is unencrypted (port 53 UDP/TCP) — susceptible to sniffing
- DNS cache poisoning (Kaminsky attack)
- DNS over HTTPS (DoH) and DNS over TLS (DoT) are modern mitigations

---

## HTTP/1.1

```
GET /index.html HTTP/1.1\r\n
Host: example.com\r\n
User-Agent: Mozilla/5.0\r\n
Accept: text/html\r\n
\r\n
```

**Key security headers:**
| Header | Purpose |
|--------|---------|
| `Strict-Transport-Security` | Force HTTPS |
| `Content-Security-Policy`  | Prevent XSS |
| `X-Frame-Options`          | Prevent clickjacking |
| `X-Content-Type-Options`   | Prevent MIME sniffing |

---

## TLS Handshake (simplified)

```
Client                              Server
  │── ClientHello ────────────────▶ │  TLS version, cipher suites, random
  │◀─ ServerHello ─────────────────│  chosen cipher, session ID, random
  │◀─ Certificate ─────────────────│  X.509 certificate
  │◀─ ServerHelloDone ─────────────│
  │── ClientKeyExchange ──────────▶│  encrypted pre-master secret
  │── ChangeCipherSpec ───────────▶│
  │── Finished ──────────────────▶ │
  │◀─ ChangeCipherSpec ────────────│
  │◀─ Finished ─────────────────── │
  │════ Encrypted Application Data ═│
```

TLS traffic appears as opaque binary in NetScope's payload view — this is intentional and correct. Only the handshake metadata (TLS version, SNI hostname in ClientHello) is visible without the private key.

---

*Last updated: 2025 | NetScope Cybersecurity Internship Project*
