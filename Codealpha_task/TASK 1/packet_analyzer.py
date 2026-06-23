#!/usr/bin/env python3
"""
================================================================================
  NetScope - Network Packet Analyzer
  Author  : [Your Name]
  Purpose : Cybersecurity Internship Project — Packet Analysis & Protocol Study
  Tools   : scapy, socket, struct, dpkt
================================================================================

Concepts demonstrated:
  • Live packet capture using Scapy
  • Offline PCAP file analysis
  • Layer-by-layer packet dissection (Ethernet → IP → TCP/UDP → Payload)
  • Protocol identification (TCP, UDP, ICMP, DNS, HTTP, ARP)
  • Session tracking and flow reconstruction
  • Payload extraction and display
  • Port-based service inference
  • Statistics collection and summary reporting
"""

import os
import sys
import time
import socket
import struct
import argparse
import datetime
from collections import defaultdict, Counter

# ── Dependency check ────────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, rdpcap, wrpcap,
        Ether, IP, IPv6, TCP, UDP, ICMP, ICMPv6,
        ARP, DNS, DNSQR, DNSRR,
        Raw, Packet,
        get_if_list
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not found. Install: pip install scapy")
    print("    Falling back to raw-socket mode (Linux only, requires root).\n")

# ── Color helpers (ANSI) ─────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"
    WHITE  = "\033[97m"
    GREY   = "\033[90m"

def colored(text, color):
    """Return ANSI-colored text (suppressed on Windows cmd)."""
    if os.name == "nt":
        return text
    return f"{color}{text}{C.RESET}"

# ── Well-known ports → service names ─────────────────────────────────────────
PORT_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client",
    69: "TFTP", 80: "HTTP", 110: "POP3", 119: "NNTP",
    123: "NTP", 143: "IMAP", 161: "SNMP", 194: "IRC",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "SMTP-Submission", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}

def port_service(port):
    """Return service name or just the port number."""
    return PORT_SERVICES.get(port, str(port))

# ── Protocol color map ────────────────────────────────────────────────────────
PROTO_COLOR = {
    "TCP":   C.BLUE,
    "UDP":   C.GREEN,
    "ICMP":  C.YELLOW,
    "ARP":   C.MAGENTA,
    "DNS":   C.CYAN,
    "HTTP":  C.RED,
    "HTTPS": C.RED,
    "OTHER": C.GREY,
}

def proto_color(proto):
    return PROTO_COLOR.get(proto.upper(), C.GREY)

# ── Packet statistics tracker ─────────────────────────────────────────────────
class Stats:
    def __init__(self):
        self.total        = 0
        self.protocols    = Counter()
        self.src_ips      = Counter()
        self.dst_ips      = Counter()
        self.src_ports    = Counter()
        self.dst_ports    = Counter()
        self.total_bytes  = 0
        self.start_time   = time.time()
        self.tcp_flags    = Counter()
        self.dns_queries  = []
        self.http_hosts   = []
        self.sessions     = defaultdict(int)   # (src_ip, dst_ip, proto) → byte count

    def update(self, pkt_info: dict):
        self.total       += 1
        self.total_bytes += pkt_info.get("length", 0)
        proto = pkt_info.get("protocol", "OTHER")
        self.protocols[proto] += 1
        if pkt_info.get("src_ip"):
            self.src_ips[pkt_info["src_ip"]] += 1
        if pkt_info.get("dst_ip"):
            self.dst_ips[pkt_info["dst_ip"]] += 1
        if pkt_info.get("src_port"):
            self.src_ports[pkt_info["src_port"]] += 1
        if pkt_info.get("dst_port"):
            self.dst_ports[pkt_info["dst_port"]] += 1
        if pkt_info.get("tcp_flags"):
            self.tcp_flags[pkt_info["tcp_flags"]] += 1
        if pkt_info.get("dns_query"):
            self.dns_queries.append(pkt_info["dns_query"])
        if pkt_info.get("http_host"):
            self.http_hosts.append(pkt_info["http_host"])
        sess_key = (
            pkt_info.get("src_ip","?"),
            pkt_info.get("dst_ip","?"),
            proto
        )
        self.sessions[sess_key] += pkt_info.get("length", 0)

    def elapsed(self):
        return time.time() - self.start_time

# ── Core packet dissector ─────────────────────────────────────────────────────
class PacketDissector:
    """
    Dissects a Scapy packet into a structured dictionary and formats it
    for human-readable terminal output.

    Layer walk:
        Ethernet → IP/IPv6/ARP → TCP/UDP/ICMP → Application payload
    """

    def __init__(self, show_payload=True, max_payload=128, verbose=False):
        self.show_payload = show_payload
        self.max_payload  = max_payload
        self.verbose      = verbose

    def dissect(self, pkt) -> dict:
        """Return a dictionary with all extracted fields."""
        info = {
            "timestamp":   datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "length":      len(pkt),
            "protocol":    "OTHER",
            "src_ip":      None,
            "dst_ip":      None,
            "src_port":    None,
            "dst_port":    None,
            "src_mac":     None,
            "dst_mac":     None,
            "ttl":         None,
            "tcp_flags":   None,
            "seq":         None,
            "ack":         None,
            "window":      None,
            "payload":     None,
            "payload_hex": None,
            "dns_query":   None,
            "dns_resp":    None,
            "http_host":   None,
            "arp_op":      None,
            "icmp_type":   None,
            "icmp_code":   None,
            "summary":     "",
        }

        # ── Layer 2: Ethernet ──────────────────────────────────────────────
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            info["src_mac"] = eth.src
            info["dst_mac"] = eth.dst

        # ── Layer 3: ARP ───────────────────────────────────────────────────
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            info["protocol"] = "ARP"
            info["src_ip"]   = arp.psrc
            info["dst_ip"]   = arp.pdst
            info["arp_op"]   = "request" if arp.op == 1 else "reply"
            info["summary"]  = (
                f"ARP {info['arp_op'].upper()}: "
                f"Who has {arp.pdst}? Tell {arp.psrc}"
                if arp.op == 1
                else f"ARP REPLY: {arp.psrc} is at {arp.hwsrc}"
            )
            return info

        # ── Layer 3: IP ────────────────────────────────────────────────────
        if pkt.haslayer(IP):
            ip = pkt[IP]
            info["src_ip"] = ip.src
            info["dst_ip"] = ip.dst
            info["ttl"]    = ip.ttl

        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            info["src_ip"] = ip.src
            info["dst_ip"] = ip.dst

        # ── Layer 4: ICMP ──────────────────────────────────────────────────
        if pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            info["protocol"]  = "ICMP"
            info["icmp_type"] = icmp.type
            info["icmp_code"] = icmp.code
            type_names = {0: "Echo Reply", 3: "Dest Unreachable",
                          8: "Echo Request", 11: "Time Exceeded"}
            type_str = type_names.get(icmp.type, f"Type {icmp.type}")
            info["summary"] = (
                f"ICMP {type_str} "
                f"{info['src_ip']} → {info['dst_ip']}"
            )
            return info

        # ── Layer 4: TCP ───────────────────────────────────────────────────
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            info["protocol"] = "TCP"
            info["src_port"] = tcp.sport
            info["dst_port"] = tcp.dport
            info["seq"]      = tcp.seq
            info["ack"]      = tcp.ack
            info["window"]   = tcp.window

            # Decode TCP flags
            flag_map = {
                0x001: "FIN", 0x002: "SYN", 0x004: "RST",
                0x008: "PSH", 0x010: "ACK", 0x020: "URG",
                0x040: "ECE", 0x080: "CWR",
            }
            flags = [v for k, v in flag_map.items() if tcp.flags & k]
            info["tcp_flags"] = "|".join(flags) if flags else "NONE"

            # Application-layer detection
            dport, sport = tcp.dport, tcp.sport
            if dport in (80, 8080) or sport in (80, 8080):
                info["protocol"] = "HTTP"
            elif dport == 443 or sport == 443:
                info["protocol"] = "HTTPS"

            # Payload
            if pkt.haslayer(Raw):
                raw = pkt[Raw].load
                info["payload"]     = self._safe_decode(raw)
                info["payload_hex"] = raw.hex()
                # HTTP host extraction
                if b"Host:" in raw:
                    for line in raw.split(b"\r\n"):
                        if line.startswith(b"Host:"):
                            info["http_host"] = line.split(b":", 1)[1].strip().decode(errors="replace")

            info["summary"] = (
                f"TCP {info['src_ip']}:{port_service(tcp.sport)} → "
                f"{info['dst_ip']}:{port_service(tcp.dport)} "
                f"[{info['tcp_flags']}] "
                f"Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}"
            )
            return info

        # ── Layer 4: UDP ───────────────────────────────────────────────────
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            info["protocol"] = "UDP"
            info["src_port"] = udp.sport
            info["dst_port"] = udp.dport

            # DNS
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                info["protocol"] = "DNS"
                if pkt.haslayer(DNSQR) and dns.qd:
                    qname = dns.qd.qname.decode(errors="replace").rstrip(".")
                    info["dns_query"] = qname
                    info["summary"] = f"DNS Query: {qname}"
                if dns.an:
                    answers = []
                    rr = dns.an
                    while rr:
                        if hasattr(rr, "rdata"):
                            answers.append(str(rr.rdata))
                        rr = rr.payload if hasattr(rr, "payload") and isinstance(rr.payload, DNSRR) else None
                    info["dns_resp"] = ", ".join(answers)
                    info["summary"] = f"DNS Response: {', '.join(answers)}"
            else:
                # Generic UDP
                if pkt.haslayer(Raw):
                    raw = pkt[Raw].load
                    info["payload"]     = self._safe_decode(raw)
                    info["payload_hex"] = raw.hex()
                info["summary"] = (
                    f"UDP {info['src_ip']}:{port_service(udp.sport)} → "
                    f"{info['dst_ip']}:{port_service(udp.dport)}"
                )
            return info

        # ── Fallback ───────────────────────────────────────────────────────
        info["summary"] = pkt.summary()
        return info

    @staticmethod
    def _safe_decode(raw: bytes, limit=256) -> str:
        """Decode bytes to string, replacing non-printable chars."""
        try:
            text = raw[:limit].decode("utf-8", errors="replace")
        except Exception:
            text = raw[:limit].decode("latin-1", errors="replace")
        # Replace non-printable with dots
        return "".join(c if c.isprintable() or c in "\n\r\t" else "." for c in text)


# ── Terminal formatter ────────────────────────────────────────────────────────
class TerminalFormatter:
    """Pretty-prints dissected packet info to the terminal."""

    def __init__(self, show_payload=True, max_payload=128, compact=False):
        self.show_payload = show_payload
        self.max_payload  = max_payload
        self.compact      = compact
        self.pkt_count    = 0

    def print_packet(self, info: dict):
        self.pkt_count += 1
        proto = info["protocol"]
        color = proto_color(proto)

        if self.compact:
            self._print_compact(info, color, proto)
        else:
            self._print_verbose(info, color, proto)

    def _print_compact(self, info, color, proto):
        num  = colored(f"[{self.pkt_count:>5}]", C.GREY)
        ts   = colored(info["timestamp"], C.GREY)
        pr   = colored(f"{proto:<6}", color)
        ln   = colored(f"{info['length']:>5}B", C.WHITE)
        summ = info["summary"] or f"{info.get('src_ip','?')} → {info.get('dst_ip','?')}"
        print(f"{num} {ts} {pr} {ln}  {summ}")

    def _print_verbose(self, info, color, proto):
        width = 70
        border = colored("─" * width, C.GREY)
        print(border)

        # Header line
        badge = colored(f" {proto} ", color + C.BOLD)
        ts    = colored(info["timestamp"], C.GREY)
        size  = colored(f"{info['length']} bytes", C.WHITE)
        print(f"  {badge}  {ts}  │  {size}  │  Packet #{self.pkt_count}")

        # Addresses
        if info["src_ip"]:
            src = colored(info["src_ip"], C.GREEN)
            dst = colored(info["dst_ip"], C.RED)
            arrow = colored("→", C.GREY)
            if info["src_port"]:
                src += colored(f":{port_service(info['src_port'])}", C.CYAN)
                dst += colored(f":{port_service(info['dst_port'])}", C.CYAN)
            print(f"  {src}  {arrow}  {dst}")

        # MAC addresses
        if info["src_mac"]:
            print(colored(f"  MAC: {info['src_mac']} → {info['dst_mac']}", C.GREY))

        # TTL / TCP details
        details = []
        if info["ttl"] is not None:
            details.append(f"TTL={info['ttl']}")
        if info["tcp_flags"]:
            details.append(colored(f"[{info['tcp_flags']}]", C.YELLOW))
        if info["seq"] is not None:
            details.append(f"Seq={info['seq']}")
        if info["window"] is not None:
            details.append(f"Win={info['window']}")
        if details:
            print("  " + "  ".join(details))

        # ICMP
        if info["icmp_type"] is not None:
            print(colored(f"  ICMP Type={info['icmp_type']} Code={info['icmp_code']}", C.YELLOW))

        # ARP
        if info["arp_op"]:
            print(colored(f"  ARP {info['arp_op'].upper()}: {info['summary']}", C.MAGENTA))

        # DNS
        if info["dns_query"]:
            print(colored(f"  DNS Query  : {info['dns_query']}", C.CYAN))
        if info["dns_resp"]:
            print(colored(f"  DNS Answer : {info['dns_resp']}", C.CYAN))

        # HTTP host
        if info["http_host"]:
            print(colored(f"  HTTP Host  : {info['http_host']}", C.RED))

        # Payload
        if self.show_payload and info["payload"]:
            payload_preview = info["payload"][:self.max_payload]
            print(colored("  ╔═ Payload (ASCII) ════════════", C.GREY))
            for line in payload_preview.splitlines()[:6]:
                print(colored(f"  ║ ", C.GREY) + colored(line, C.WHITE))
            if len(info["payload"]) > self.max_payload:
                print(colored(f"  ║ ... ({len(info['payload'])} bytes total)", C.GREY))
            print(colored("  ╚══════════════════════════════", C.GREY))


# ── Statistics reporter ───────────────────────────────────────────────────────
class StatsReporter:
    """Prints a formatted summary report from a Stats object."""

    def report(self, stats: Stats):
        elapsed = stats.elapsed()
        width   = 70
        sep     = colored("═" * width, C.CYAN)

        print(f"\n{sep}")
        print(colored("  📊  CAPTURE SUMMARY", C.BOLD + C.CYAN))
        print(sep)

        print(colored(f"\n  Total Packets   : ", C.WHITE) + colored(str(stats.total), C.GREEN))
        print(colored(f"  Total Data      : ", C.WHITE) + colored(f"{stats.total_bytes:,} bytes", C.GREEN))
        print(colored(f"  Duration        : ", C.WHITE) + colored(f"{elapsed:.1f}s", C.GREEN))
        if elapsed > 0:
            pps = stats.total / elapsed
            bps = stats.total_bytes * 8 / elapsed
            print(colored(f"  Throughput      : ", C.WHITE) +
                  colored(f"{pps:.1f} pkt/s  |  {bps/1000:.1f} kbps", C.GREEN))

        # Protocol breakdown
        print(colored("\n  ── Protocol Breakdown ──────────────────────────────", C.GREY))
        for proto, count in stats.protocols.most_common():
            bar_len = int(count / max(stats.protocols.values()) * 20)
            bar = colored("█" * bar_len, proto_color(proto))
            pct = count / stats.total * 100
            print(f"    {colored(f'{proto:<8}', proto_color(proto))} {bar} {count:>5}  ({pct:.1f}%)")

        # Top talkers
        print(colored("\n  ── Top Source IPs ──────────────────────────────────", C.GREY))
        for ip, cnt in stats.src_ips.most_common(5):
            print(f"    {colored(ip, C.GREEN):<20}  {cnt} packets")

        print(colored("\n  ── Top Destination IPs ─────────────────────────────", C.GREY))
        for ip, cnt in stats.dst_ips.most_common(5):
            print(f"    {colored(ip, C.RED):<20}  {cnt} packets")

        # Top ports
        print(colored("\n  ── Top Destination Ports ───────────────────────────", C.GREY))
        for port, cnt in stats.dst_ports.most_common(5):
            svc = port_service(port) if isinstance(port, int) else str(port)
            print(f"    {colored(f'{port}/{svc}', C.CYAN):<22}  {cnt} packets")

        # TCP flags
        if stats.tcp_flags:
            print(colored("\n  ── TCP Flag Distribution ───────────────────────────", C.GREY))
            for flags, cnt in stats.tcp_flags.most_common():
                print(f"    {colored(flags, C.YELLOW):<20}  {cnt}")

        # DNS
        if stats.dns_queries:
            unique_dns = list(dict.fromkeys(stats.dns_queries))[:8]
            print(colored("\n  ── DNS Queries Observed ────────────────────────────", C.GREY))
            for q in unique_dns:
                print(f"    {colored(q, C.CYAN)}")

        # HTTP
        if stats.http_hosts:
            unique_hosts = list(dict.fromkeys(stats.http_hosts))[:8]
            print(colored("\n  ── HTTP Hosts Observed ─────────────────────────────", C.GREY))
            for h in unique_hosts:
                print(f"    {colored(h, C.RED)}")

        # Top sessions
        print(colored("\n  ── Top Sessions (by bytes) ─────────────────────────", C.GREY))
        top_sessions = sorted(stats.sessions.items(), key=lambda x: x[1], reverse=True)[:5]
        for (src, dst, proto), nbytes in top_sessions:
            print(f"    {colored(proto, proto_color(proto)):<6} "
                  f"{colored(src, C.GREEN)} → {colored(dst, C.RED)} : "
                  f"{nbytes:,}B")

        print(f"\n{sep}\n")


# ── Live capture engine ───────────────────────────────────────────────────────
class LiveCapture:
    """
    Captures packets live from a network interface using Scapy.

    Concept: sniff() hooks into the OS packet capture layer (libpcap/WinPcap).
    Each packet traverses the kernel's networking stack from the NIC driver
    up through protocol layers before being delivered here.
    """

    def __init__(self, iface=None, count=0, timeout=None,
                 bpf_filter="", show_payload=True, compact=False,
                 max_payload=128, save_file=None):
        self.iface       = iface
        self.count       = count          # 0 = unlimited
        self.timeout     = timeout
        self.bpf_filter  = bpf_filter     # e.g. "tcp port 80"
        self.dissector   = PacketDissector(show_payload, max_payload)
        self.formatter   = TerminalFormatter(show_payload, max_payload, compact)
        self.stats       = Stats()
        self.save_file   = save_file
        self.saved_pkts  = []

    def _handle(self, pkt):
        """Callback invoked by Scapy for every captured packet."""
        info = self.dissector.dissect(pkt)
        self.stats.update(info)
        self.formatter.print_packet(info)
        if self.save_file:
            self.saved_pkts.append(pkt)

    def start(self):
        print(colored("\n  🔬  NetScope — Live Capture", C.BOLD + C.CYAN))
        print(colored(f"  Interface : {self.iface or 'default'}", C.WHITE))
        print(colored(f"  Filter    : {self.bpf_filter or 'none'}", C.WHITE))
        print(colored(f"  Count     : {self.count or '∞'}", C.WHITE))
        print(colored("  Press Ctrl+C to stop.\n", C.GREY))

        try:
            sniff(
                iface   = self.iface,
                prn     = self._handle,
                count   = self.count,
                timeout = self.timeout,
                filter  = self.bpf_filter,
                store   = False,
            )
        except KeyboardInterrupt:
            print(colored("\n  [!] Capture stopped by user.", C.YELLOW))
        except PermissionError:
            print(colored("\n  [!] Permission denied. Run with sudo/admin rights.", C.RED))
            sys.exit(1)
        finally:
            if self.save_file and self.saved_pkts:
                wrpcap(self.save_file, self.saved_pkts)
                print(colored(f"  [+] Saved {len(self.saved_pkts)} packets → {self.save_file}", C.GREEN))

        StatsReporter().report(self.stats)


# ── Offline PCAP analyzer ─────────────────────────────────────────────────────
class PcapAnalyzer:
    """
    Reads and dissects packets from an existing .pcap/.pcapng file.

    Use-case: post-mortem analysis of captures taken with tcpdump/Wireshark.
    """

    def __init__(self, filepath, show_payload=True, compact=False,
                 max_payload=128, proto_filter=None):
        self.filepath     = filepath
        self.dissector    = PacketDissector(show_payload, max_payload)
        self.formatter    = TerminalFormatter(show_payload, max_payload, compact)
        self.stats        = Stats()
        self.proto_filter = proto_filter.upper() if proto_filter else None

    def analyze(self):
        if not os.path.exists(self.filepath):
            print(colored(f"[!] File not found: {self.filepath}", C.RED))
            sys.exit(1)

        print(colored(f"\n  📂  Analyzing: {self.filepath}", C.BOLD + C.CYAN))
        packets = rdpcap(self.filepath)
        print(colored(f"  Loaded {len(packets)} packets.\n", C.WHITE))

        for pkt in packets:
            info = self.dissector.dissect(pkt)
            if self.proto_filter and info["protocol"] != self.proto_filter:
                continue
            self.stats.update(info)
            self.formatter.print_packet(info)

        StatsReporter().report(self.stats)


# ── Raw-socket fallback (Linux, no Scapy) ────────────────────────────────────
class RawSocketCapture:
    """
    Minimal packet capture using raw sockets — no third-party dependencies.

    Educational note:
      AF_PACKET + SOCK_RAW gives access to frames at the Ethernet level.
      ETH_P_ALL = 0x0003 tells the kernel to deliver ALL frame types.
      This requires CAP_NET_RAW or root on Linux.
    """

    ETH_P_ALL = 0x0003
    IP_PROTO  = {1: "ICMP", 6: "TCP", 17: "UDP"}

    def __init__(self, count=20, iface=None):
        self.count = count
        self.iface = iface
        self.stats = Stats()

    def _parse_eth(self, data):
        dst = ":".join(f"{b:02x}" for b in data[0:6])
        src = ":".join(f"{b:02x}" for b in data[6:12])
        proto = struct.unpack("!H", data[12:14])[0]
        return dst, src, proto, data[14:]

    def _parse_ip(self, data):
        ihl    = (data[0] & 0x0F) * 4
        proto  = data[9]
        src_ip = socket.inet_ntoa(data[12:16])
        dst_ip = socket.inet_ntoa(data[16:20])
        return src_ip, dst_ip, proto, data[ihl:]

    def _parse_tcp(self, data):
        src_port, dst_port, seq, ack = struct.unpack("!HHLL", data[:12])
        offset = (data[12] >> 4) * 4
        flags  = data[13]
        flag_names = []
        for bit, name in [(0x01,"FIN"),(0x02,"SYN"),(0x04,"RST"),
                          (0x08,"PSH"),(0x10,"ACK"),(0x20,"URG")]:
            if flags & bit:
                flag_names.append(name)
        payload = data[offset:]
        return src_port, dst_port, seq, ack, "|".join(flag_names), payload

    def _parse_udp(self, data):
        src_port, dst_port = struct.unpack("!HH", data[:4])
        return src_port, dst_port, data[8:]

    def capture(self):
        print(colored("\n  🔬  NetScope — Raw Socket Capture (no-dependency mode)", C.BOLD + C.CYAN))
        print(colored(f"  Count: {self.count}\n", C.WHITE))

        if sys.platform != "linux":
            print(colored("[!] Raw socket capture only supported on Linux.", C.RED))
            return

        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(self.ETH_P_ALL))
            if self.iface:
                sock.bind((self.iface, 0))
        except PermissionError:
            print(colored("[!] Root required for raw sockets.", C.RED))
            sys.exit(1)

        captured = 0
        try:
            while captured < self.count:
                raw, addr = sock.recvfrom(65535)
                captured += 1
                dst_mac, src_mac, eth_proto, payload = self._parse_eth(raw)

                if eth_proto != 0x0800:   # Only IPv4
                    continue

                src_ip, dst_ip, ip_proto, l4 = self._parse_ip(payload)
                proto_name = self.IP_PROTO.get(ip_proto, f"PROTO-{ip_proto}")
                info = {
                    "length": len(raw), "protocol": proto_name,
                    "src_ip": src_ip, "dst_ip": dst_ip,
                    "src_port": None, "dst_port": None,
                    "tcp_flags": None, "dns_query": None, "http_host": None,
                }

                if ip_proto == 6 and len(l4) >= 14:    # TCP
                    sp, dp, seq, ack, flags, app = self._parse_tcp(l4)
                    info.update({"src_port": sp, "dst_port": dp, "tcp_flags": flags})
                    print(colored(f"[{captured:>4}]", C.GREY),
                          colored("TCP", C.BLUE),
                          colored(f"{src_ip}:{port_service(sp)}", C.GREEN), "→",
                          colored(f"{dst_ip}:{port_service(dp)}", C.RED),
                          colored(f"[{flags}]", C.YELLOW),
                          colored(f"{len(raw)}B", C.WHITE))

                elif ip_proto == 17 and len(l4) >= 8:   # UDP
                    sp, dp, app = self._parse_udp(l4)
                    info.update({"src_port": sp, "dst_port": dp})
                    print(colored(f"[{captured:>4}]", C.GREY),
                          colored("UDP", C.GREEN),
                          colored(f"{src_ip}:{port_service(sp)}", C.GREEN), "→",
                          colored(f"{dst_ip}:{port_service(dp)}", C.RED),
                          colored(f"{len(raw)}B", C.WHITE))

                elif ip_proto == 1:                      # ICMP
                    print(colored(f"[{captured:>4}]", C.GREY),
                          colored("ICMP", C.YELLOW),
                          colored(src_ip, C.GREEN), "→",
                          colored(dst_ip, C.RED),
                          colored(f"{len(raw)}B", C.WHITE))

                self.stats.update(info)

        except KeyboardInterrupt:
            print(colored("\n  [!] Stopped.", C.YELLOW))
        finally:
            sock.close()

        StatsReporter().report(self.stats)


# ── Protocol education module ─────────────────────────────────────────────────
def print_protocol_guide():
    """Print a reference guide on key networking protocols."""
    guides = [
        ("ETHERNET (Layer 2)", C.MAGENTA, [
            "• 14-byte header: Dst MAC (6B) | Src MAC (6B) | EtherType (2B)",
            "• EtherType 0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6",
            "• Operates within a LAN segment; no routing awareness",
        ]),
        ("IP (Layer 3 — RFC 791)", C.BLUE, [
            "• Version (4b) | IHL (4b) | DSCP | Total Length | ID | Flags | Frag Offset",
            "• TTL: decremented at each hop; 0 → ICMP Time Exceeded",
            "• Protocol field: 1=ICMP, 6=TCP, 17=UDP",
            "• Src/Dst IP: 32-bit (IPv4) or 128-bit (IPv6)",
        ]),
        ("TCP (Layer 4 — RFC 793)", C.CYAN, [
            "• Reliable, ordered, connection-oriented",
            "• 3-way handshake: SYN → SYN-ACK → ACK",
            "• Flags: SYN, ACK, FIN, RST, PSH, URG",
            "• Flow control via sliding window (Window field)",
            "• Congestion control: slow start, AIMD, fast retransmit",
        ]),
        ("UDP (Layer 4 — RFC 768)", C.GREEN, [
            "• Connectionless, no delivery guarantee — low overhead",
            "• 8-byte header: Src Port | Dst Port | Length | Checksum",
            "• Used by DNS (53), DHCP (67/68), NTP (123), video/VoIP",
        ]),
        ("ICMP (Layer 3.5 — RFC 792)", C.YELLOW, [
            "• Control messages: Echo (ping), Dest Unreachable, Time Exceeded",
            "• Type 8/0: Echo Request/Reply (ping)",
            "• Type 3: Destination Unreachable (various codes for host/port/net)",
            "• Type 11: TTL Exceeded in Transit (used by traceroute)",
        ]),
        ("DNS (Application — RFC 1035)", C.CYAN, [
            "• Maps domain names → IP addresses (A/AAAA records)",
            "• UDP port 53 (fallback TCP for large responses)",
            "• Query types: A, AAAA, MX, CNAME, NS, PTR, TXT, SOA",
            "• Recursive vs Iterative resolution",
        ]),
        ("ARP (RFC 826)", C.MAGENTA, [
            "• Resolves IPv4 addresses to MAC addresses on a LAN",
            "• ARP Request: broadcast 'Who has 192.168.1.1?'",
            "• ARP Reply: unicast 'I'm at aa:bb:cc:dd:ee:ff'",
            "• ARP cache poisoning: classic MITM attack vector",
        ]),
        ("HTTP / HTTPS", C.RED, [
            "• HTTP: plaintext, TCP port 80; HTTPS: TLS-encrypted, port 443",
            "• Methods: GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH",
            "• Headers: Host, User-Agent, Content-Type, Authorization, Cookie",
            "• Status codes: 2xx OK, 3xx Redirect, 4xx Client Error, 5xx Server Error",
        ]),
    ]

    print(colored("\n  📖  NETWORKING PROTOCOL REFERENCE GUIDE", C.BOLD + C.CYAN))
    print(colored("  " + "═" * 60, C.CYAN))
    for title, color, bullets in guides:
        print(f"\n  {colored(f'▶  {title}', color + C.BOLD)}")
        for b in bullets:
            print(colored(f"     {b}", C.WHITE))
    print()


# ── List interfaces ───────────────────────────────────────────────────────────
def list_interfaces():
    print(colored("\n  Available network interfaces:", C.CYAN))
    if SCAPY_AVAILABLE:
        for iface in get_if_list():
            print(f"    • {colored(iface, C.GREEN)}")
    else:
        # Fallback
        if sys.platform == "linux":
            import subprocess
            result = subprocess.run(["ip", "-o", "link", "show"],
                                    capture_output=True, text=True)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) > 1:
                    name = parts[1].rstrip(":")
                    print(f"    • {colored(name, C.GREEN)}")
    print()


# ── CLI entry point ───────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="NetScope — Network Packet Analyzer for Cybersecurity Study",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python packet_analyzer.py --live                      # capture on default interface
  sudo python packet_analyzer.py --live -i eth0 -n 100      # 100 packets on eth0
  sudo python packet_analyzer.py --live -f "tcp port 80"    # HTTP traffic only
  sudo python packet_analyzer.py --live --save capture.pcap # save to file
  python packet_analyzer.py --pcap sample.pcap              # analyze saved file
  python packet_analyzer.py --pcap sample.pcap --filter DNS # show DNS only
  python packet_analyzer.py --guide                         # protocol reference
  python packet_analyzer.py --list-ifaces                   # show interfaces
        """,
    )

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live",       action="store_true",  help="Live packet capture")
    mode.add_argument("--pcap",       metavar="FILE",        help="Analyze a .pcap file")
    mode.add_argument("--raw",        action="store_true",  help="Raw socket capture (no Scapy, Linux root)")
    mode.add_argument("--guide",      action="store_true",  help="Print protocol reference guide")
    mode.add_argument("--list-ifaces",action="store_true",  help="List network interfaces")

    parser.add_argument("-i", "--iface",   default=None,  help="Network interface (e.g. eth0, wlan0)")
    parser.add_argument("-n", "--count",   type=int, default=0, help="Packet count (0=unlimited)")
    parser.add_argument("-t", "--timeout", type=int, default=None, help="Capture timeout in seconds")
    parser.add_argument("-f", "--filter",  default="",    help="BPF filter string (live) or protocol name (pcap)")
    parser.add_argument("--no-payload",    action="store_true", help="Hide payload content")
    parser.add_argument("--compact",       action="store_true", help="One-line-per-packet output")
    parser.add_argument("--max-payload",   type=int, default=128, help="Max payload bytes to show")
    parser.add_argument("--save",          metavar="FILE",       help="Save captured packets to .pcap")

    args = parser.parse_args()

    if args.guide:
        print_protocol_guide()
        return

    if args.list_ifaces:
        list_interfaces()
        return

    if args.live:
        if not SCAPY_AVAILABLE:
            print(colored("[!] Scapy required for live capture. Install: pip install scapy", C.RED))
            sys.exit(1)
        cap = LiveCapture(
            iface       = args.iface,
            count       = args.count,
            timeout     = args.timeout,
            bpf_filter  = args.filter,
            show_payload= not args.no_payload,
            compact     = args.compact,
            max_payload = args.max_payload,
            save_file   = args.save,
        )
        cap.start()

    elif args.pcap:
        if not SCAPY_AVAILABLE:
            print(colored("[!] Scapy required for PCAP analysis.", C.RED))
            sys.exit(1)
        analyzer = PcapAnalyzer(
            filepath     = args.pcap,
            show_payload = not args.no_payload,
            compact      = args.compact,
            max_payload  = args.max_payload,
            proto_filter = args.filter or None,
        )
        analyzer.analyze()

    elif args.raw:
        raw_cap = RawSocketCapture(
            count = args.count or 50,
            iface = args.iface,
        )
        raw_cap.capture()


if __name__ == "__main__":
    main()
