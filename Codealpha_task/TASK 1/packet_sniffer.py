#!/usr/bin/env python3
"""
Network Packet Sniffer - Cybersecurity Internship Tool
Captures, analyzes, and logs network traffic packets.
Requires: scapy, colorama
Install: pip install scapy colorama
Run as root/admin for full packet capture.
"""

import sys
import os
import time
import json
import signal
import argparse
import datetime
from collections import defaultdict, Counter

try:
    from scapy.all import (
        sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR,
        ARP, Ether, Raw, wrpcap, rdpcap, get_if_list
    )
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    from colorama import Fore, Back, Style, init
    init(autoreset=True)
    COLORS = True
except ImportError:
    COLORS = False

# ─────────────────────────────────────────────
# Color helpers (graceful fallback)
# ─────────────────────────────────────────────

def color(text, fg="", bold=False):
    if not COLORS:
        return text
    prefix = (Style.BRIGHT if bold else "") + fg
    return f"{prefix}{text}{Style.RESET_ALL}"

RED    = Fore.RED    if COLORS else ""
GREEN  = Fore.GREEN  if COLORS else ""
YELLOW = Fore.YELLOW if COLORS else ""
CYAN   = Fore.CYAN   if COLORS else ""
BLUE   = Fore.BLUE   if COLORS else ""
MAGENTA= Fore.MAGENTA if COLORS else ""
WHITE  = Fore.WHITE  if COLORS else ""


# ─────────────────────────────────────────────
# Protocol Constants
# ─────────────────────────────────────────────

WELL_KNOWN_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

SUSPICIOUS_PORTS = {22, 23, 4444, 5555, 6666, 7777, 8888, 9999, 31337, 12345}
SUSPICIOUS_KEYWORDS = [b"cmd.exe", b"/bin/sh", b"password", b"passwd", b"eval(", b"exec("]


# ─────────────────────────────────────────────
# Statistics Tracker
# ─────────────────────────────────────────────

class PacketStats:
    def __init__(self):
        self.total = 0
        self.protocols = Counter()
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.ports = Counter()
        self.bytes_total = 0
        self.start_time = time.time()
        self.suspicious_count = 0
        self.dns_queries = []
        self.http_requests = []
        self.arp_table = {}  # ip -> mac mapping

    def elapsed(self):
        return time.time() - self.start_time

    def pps(self):
        elapsed = self.elapsed()
        return self.total / elapsed if elapsed > 0 else 0

    def summary(self):
        return {
            "total_packets": self.total,
            "total_bytes": self.bytes_total,
            "duration_seconds": round(self.elapsed(), 2),
            "packets_per_second": round(self.pps(), 2),
            "suspicious_events": self.suspicious_count,
            "top_protocols": dict(self.protocols.most_common(5)),
            "top_src_ips": dict(self.src_ips.most_common(5)),
            "top_dst_ips": dict(self.dst_ips.most_common(5)),
            "top_ports": dict(self.ports.most_common(10)),
        }


# ─────────────────────────────────────────────
# Packet Analyzer
# ─────────────────────────────────────────────

class PacketAnalyzer:
    def __init__(self, config):
        self.config = config
        self.stats = PacketStats()
        self.log_file = None
        self.pcap_packets = []

        if config.get("log_file"):
            self.log_file = open(config["log_file"], "a", encoding="utf-8")

        self._print_banner()

    def _print_banner(self):
        banner = f"""
{color('╔══════════════════════════════════════════════════════╗', CYAN, bold=True)}
{color('║     🔍  NETWORK PACKET SNIFFER  v1.0                ║', CYAN, bold=True)}
{color('║         Cybersecurity Internship Tool                ║', CYAN, bold=True)}
{color('╚══════════════════════════════════════════════════════╝', CYAN, bold=True)}
  Interface : {color(self.config.get('iface', 'default'), YELLOW)}
  Filter    : {color(self.config.get('filter', 'none'), YELLOW)}
  Max Pkts  : {color(str(self.config.get('count', '∞')), YELLOW)}
  Log File  : {color(self.config.get('log_file', 'none'), YELLOW)}
  PCAP Out  : {color(self.config.get('pcap_out', 'none'), YELLOW)}
  Started   : {color(datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), GREEN)}
{color('─' * 56, CYAN)}
"""
        print(banner)

    def _log(self, message):
        if self.log_file:
            self.log_file.write(message + "\n")
            self.log_file.flush()

    def _resolve_port(self, port):
        return WELL_KNOWN_PORTS.get(port, str(port))

    def _check_suspicious(self, packet, pkt_info):
        """Heuristic checks for suspicious traffic."""
        alerts = []

        # Suspicious ports
        if TCP in packet:
            for port in [packet[TCP].sport, packet[TCP].dport]:
                if port in SUSPICIOUS_PORTS:
                    alerts.append(f"Suspicious port {port}")

        # Plaintext Telnet
        if TCP in packet and (packet[TCP].dport == 23 or packet[TCP].sport == 23):
            alerts.append("Telnet (plaintext) detected")

        # SYN scan: SYN flag only
        if TCP in packet:
            flags = packet[TCP].flags
            if flags == 0x02:  # SYN only
                if packet[IP].dst not in [self.stats.arp_table.get(k) for k in self.stats.arp_table]:
                    alerts.append("Possible SYN scan")

        # Payload keyword detection
        if Raw in packet:
            payload = bytes(packet[Raw].load)
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in payload.lower():
                    alerts.append(f"Suspicious payload keyword: {kw.decode(errors='replace')}")

        if alerts:
            self.stats.suspicious_count += 1
            alert_str = " | ".join(alerts)
            print(color(f"  ⚠️  ALERT [{pkt_info}]: {alert_str}", RED, bold=True))
            self._log(f"[ALERT] {pkt_info} | {alert_str}")

    def process_packet(self, packet):
        self.stats.total += 1
        pkt_len = len(packet)
        self.stats.bytes_total += pkt_len
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

        if self.config.get("save_pcap"):
            self.pcap_packets.append(packet)

        # ── ARP ──────────────────────────────────────────
        if ARP in packet:
            self.stats.protocols["ARP"] += 1
            arp = packet[ARP]
            op = "Request" if arp.op == 1 else "Reply"
            if arp.op == 2:
                self.stats.arp_table[arp.psrc] = arp.hwsrc
            info = f"{timestamp}  {color('ARP', MAGENTA)}  {op}: {arp.psrc} ({arp.hwsrc}) → {arp.pdst}"
            print(info)
            self._log(f"[ARP] {op} {arp.psrc} -> {arp.pdst}")
            return

        if IP not in packet:
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        self.stats.src_ips[src_ip] += 1
        self.stats.dst_ips[dst_ip] += 1

        pkt_info = f"{src_ip} → {dst_ip}"

        # ── ICMP ─────────────────────────────────────────
        if ICMP in packet:
            self.stats.protocols["ICMP"] += 1
            icmp_type = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request"}.get(
                packet[ICMP].type, f"Type {packet[ICMP].type}"
            )
            info = (f"{timestamp}  {color('ICMP', YELLOW)}  "
                    f"{color(src_ip, CYAN)} → {color(dst_ip, CYAN)}  [{icmp_type}]  "
                    f"{color(str(pkt_len)+' B', WHITE)}")
            print(info)
            self._log(f"[ICMP] {src_ip} -> {dst_ip} [{icmp_type}] {pkt_len}B")
            return

        # ── DNS ──────────────────────────────────────────
        if UDP in packet and DNS in packet:
            self.stats.protocols["DNS"] += 1
            dns = packet[DNS]
            if dns.qr == 0 and DNSQR in packet:  # Query
                qname = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
                self.stats.dns_queries.append(qname)
                info = (f"{timestamp}  {color('DNS', GREEN)}  "
                        f"Query: {color(qname, YELLOW)}  "
                        f"from {color(src_ip, CYAN)}")
                print(info)
                self._log(f"[DNS] Query: {qname} from {src_ip}")
            elif dns.qr == 1:  # Response
                answers = []
                if dns.ancount > 0 and DNSRR in packet:
                    rr = packet[DNSRR]
                    while rr:
                        if hasattr(rr, "rdata"):
                            answers.append(str(rr.rdata))
                        rr = rr.payload if DNSRR in rr.payload else None
                info = (f"{timestamp}  {color('DNS', GREEN)}  "
                        f"Response → {color(', '.join(answers[:3]) if answers else '?', YELLOW)}")
                print(info)
                self._log(f"[DNS] Response: {answers}")
            return

        # ── TCP ──────────────────────────────────────────
        if TCP in packet:
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            self.stats.protocols["TCP"] += 1
            self.stats.ports[dport] += 1

            flags = packet[TCP].flags
            flag_str = ""
            if flags & 0x01: flag_str += "F"
            if flags & 0x02: flag_str += "S"
            if flags & 0x04: flag_str += "R"
            if flags & 0x08: flag_str += "P"
            if flags & 0x10: flag_str += "A"
            if flags & 0x20: flag_str += "U"

            service = self._resolve_port(dport)
            svc_label = f" [{color(service, MAGENTA)}]" if service != str(dport) else ""

            # HTTP layer
            http_info = ""
            if HTTPRequest in packet:
                method = packet[HTTPRequest].Method.decode(errors="replace")
                host = packet[HTTPRequest].Host.decode(errors="replace") if packet[HTTPRequest].Host else dst_ip
                path = packet[HTTPRequest].Path.decode(errors="replace")
                http_info = f"  {color(method, YELLOW)} http://{host}{path}"
                self.stats.http_requests.append(f"{method} http://{host}{path}")
                self.stats.protocols["HTTP"] += 1
            elif HTTPResponse in packet:
                status = packet[HTTPResponse].Status_Code.decode(errors="replace") if hasattr(packet[HTTPResponse], 'Status_Code') else "?"
                http_info = f"  HTTP {color(status, GREEN)}"

            # Payload preview
            payload_preview = ""
            if Raw in packet and self.config.get("show_payload"):
                raw = bytes(packet[Raw].load)[:64]
                preview = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
                payload_preview = f"\n       Payload: {color(preview, WHITE)}"

            info = (f"{timestamp}  {color('TCP', BLUE)}  "
                    f"{color(src_ip, CYAN)}:{sport} → "
                    f"{color(dst_ip, CYAN)}:{dport}{svc_label}  "
                    f"[{color(flag_str, YELLOW)}]  "
                    f"{color(str(pkt_len)+' B', WHITE)}"
                    f"{http_info}{payload_preview}")
            print(info)
            self._log(f"[TCP] {src_ip}:{sport} -> {dst_ip}:{dport} [{flag_str}] {pkt_len}B{http_info}")
            self._check_suspicious(packet, f"{src_ip}:{sport}->{dst_ip}:{dport}")
            return

        # ── UDP ──────────────────────────────────────────
        if UDP in packet:
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            self.stats.protocols["UDP"] += 1
            self.stats.ports[dport] += 1
            service = self._resolve_port(dport)
            svc_label = f" [{color(service, MAGENTA)}]" if service != str(dport) else ""

            info = (f"{timestamp}  {color('UDP', YELLOW)}  "
                    f"{color(src_ip, CYAN)}:{sport} → "
                    f"{color(dst_ip, CYAN)}:{dport}{svc_label}  "
                    f"{color(str(pkt_len)+' B', WHITE)}")
            print(info)
            self._log(f"[UDP] {src_ip}:{sport} -> {dst_ip}:{dport} {pkt_len}B")
            return

        # ── Other IP ──────────────────────────────────────
        proto_num = packet[IP].proto
        proto_name = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPv6", 89: "OSPF"}.get(proto_num, f"IP/{proto_num}")
        self.stats.protocols[proto_name] += 1
        info = (f"{timestamp}  {color(proto_name, WHITE)}  "
                f"{color(src_ip, CYAN)} → {color(dst_ip, CYAN)}  "
                f"{color(str(pkt_len)+' B', WHITE)}")
        print(info)

    def print_stats(self):
        s = self.stats
        elapsed = s.elapsed()
        print(f"\n{color('═' * 56, CYAN)}")
        print(color("  CAPTURE SUMMARY", CYAN, bold=True))
        print(color('═' * 56, CYAN))
        print(f"  Duration        : {color(f'{elapsed:.1f}s', YELLOW)}")
        print(f"  Total Packets   : {color(str(s.total), GREEN, bold=True)}")
        print(f"  Total Bytes     : {color(f'{s.bytes_total:,} B', GREEN)}")
        print(f"  Avg Rate        : {color(f'{s.pps():.1f} pkt/s', YELLOW)}")
        print(f"  Suspicious Evts : {color(str(s.suspicious_count), RED if s.suspicious_count else GREEN, bold=True)}")

        print(f"\n{color('  Top Protocols:', CYAN)}")
        for proto, cnt in s.protocols.most_common(8):
            bar = "█" * min(int(cnt / max(s.protocols.values()) * 20), 20)
            print(f"    {proto:<10} {color(bar, BLUE)} {cnt}")

        print(f"\n{color('  Top Source IPs:', CYAN)}")
        for ip, cnt in s.src_ips.most_common(5):
            print(f"    {ip:<20} {color(str(cnt), YELLOW)} pkts")

        print(f"\n{color('  Top Dest Ports:', CYAN)}")
        for port, cnt in s.ports.most_common(8):
            svc = WELL_KNOWN_PORTS.get(port, "")
            label = f" ({svc})" if svc else ""
            print(f"    {port:<8}{label:<14} {color(str(cnt), YELLOW)} pkts")

        if s.dns_queries:
            print(f"\n{color('  Recent DNS Queries:', CYAN)}")
            for q in list(dict.fromkeys(s.dns_queries))[-8:]:
                print(f"    → {color(q, GREEN)}")

        if s.http_requests:
            print(f"\n{color('  Recent HTTP Requests:', CYAN)}")
            for r in s.http_requests[-5:]:
                print(f"    → {color(r, GREEN)}")

        print(color('═' * 56, CYAN))

    def save_pcap(self, path):
        if self.pcap_packets:
            wrpcap(path, self.pcap_packets)
            print(color(f"\n  ✅  PCAP saved: {path} ({len(self.pcap_packets)} packets)", GREEN))

    def save_json_report(self, path):
        report = {
            "capture_info": {
                "timestamp": datetime.datetime.now().isoformat(),
                "interface": self.config.get("iface", "default"),
                "filter": self.config.get("filter", ""),
            },
            "statistics": self.stats.summary(),
            "dns_queries": list(dict.fromkeys(self.stats.dns_queries)),
            "http_requests": self.stats.http_requests,
            "arp_table": self.stats.arp_table,
        }
        with open(path, "w") as f:
            json.dump(report, f, indent=2)
        print(color(f"  ✅  JSON report saved: {path}", GREEN))

    def close(self):
        if self.log_file:
            self.log_file.close()


# ─────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────

def list_interfaces():
    print(color("\n  Available Network Interfaces:", CYAN, bold=True))
    try:
        for iface in get_if_list():
            print(f"    • {color(iface, YELLOW)}")
    except Exception as e:
        print(f"    Error: {e}")
    print()


def parse_args():
    parser = argparse.ArgumentParser(
        description="🔍 Network Packet Sniffer — Cybersecurity Internship Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python packet_sniffer.py                          # Capture all traffic
  sudo python packet_sniffer.py -i eth0 -c 100          # 100 packets on eth0
  sudo python packet_sniffer.py -f "tcp port 80"        # HTTP only
  sudo python packet_sniffer.py -f "udp port 53"        # DNS only
  sudo python packet_sniffer.py --pcap out.pcap         # Save to PCAP
  sudo python packet_sniffer.py --log capture.log       # Log to file
  sudo python packet_sniffer.py --payload               # Show payload preview
  python packet_sniffer.py --read capture.pcap          # Analyze existing PCAP
  python packet_sniffer.py --list-ifaces                # List interfaces
        """
    )
    parser.add_argument("-i", "--iface",    help="Network interface (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count",    type=int, default=0, help="Max packets to capture (0=unlimited)")
    parser.add_argument("-f", "--filter",   help="BPF filter (e.g. 'tcp port 80', 'host 192.168.1.1')")
    parser.add_argument("--pcap",           dest="pcap_out", help="Save captured packets to PCAP file")
    parser.add_argument("--log",            dest="log_file", help="Log output to text file")
    parser.add_argument("--report",         dest="report",   help="Save JSON summary report")
    parser.add_argument("--payload",        action="store_true", help="Show raw payload preview")
    parser.add_argument("--read",           dest="read_pcap", help="Analyze an existing PCAP file")
    parser.add_argument("--list-ifaces",    action="store_true", help="List available interfaces and exit")
    return parser.parse_args()


def main():
    if not SCAPY_AVAILABLE:
        print("❌  Scapy not installed. Run: pip install scapy colorama")
        sys.exit(1)

    args = parse_args()

    if args.list_ifaces:
        list_interfaces()
        return

    config = {
        "iface":       args.iface,
        "count":       args.count or "∞",
        "filter":      args.filter or "",
        "pcap_out":    args.pcap_out,
        "log_file":    args.log_file,
        "show_payload": args.payload,
        "save_pcap":   bool(args.pcap_out),
    }

    analyzer = PacketAnalyzer(config)

    # Handle Ctrl+C gracefully
    def on_exit(sig, frame):
        print(color("\n\n  ⏹  Capture stopped by user.", YELLOW))
        analyzer.print_stats()
        if args.pcap_out:
            analyzer.save_pcap(args.pcap_out)
        if args.report:
            analyzer.save_json_report(args.report)
        analyzer.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, on_exit)

    # ── Read existing PCAP ───────────────────────────────
    if args.read_pcap:
        print(color(f"  📂 Reading PCAP: {args.read_pcap}", CYAN))
        packets = rdpcap(args.read_pcap)
        for pkt in packets:
            analyzer.process_packet(pkt)
        analyzer.print_stats()
        if args.report:
            analyzer.save_json_report(args.report)
        analyzer.close()
        return

    # ── Live capture ─────────────────────────────────────
    print(color("  🟢 Starting live capture... (Ctrl+C to stop)\n", GREEN))

    sniff_kwargs = {
        "prn": analyzer.process_packet,
        "store": False,
    }
    if args.iface:
        sniff_kwargs["iface"] = args.iface
    if args.filter:
        sniff_kwargs["filter"] = args.filter
    if args.count:
        sniff_kwargs["count"] = args.count

    try:
        sniff(**sniff_kwargs)
    except PermissionError:
        print(color("\n  ❌  Permission denied. Run with sudo/root.", RED, bold=True))
        sys.exit(1)
    except Exception as e:
        print(color(f"\n  ❌  Error: {e}", RED))
        sys.exit(1)

    # Finished (count reached)
    analyzer.print_stats()
    if args.pcap_out:
        analyzer.save_pcap(args.pcap_out)
    if args.report:
        analyzer.save_json_report(args.report)
    analyzer.close()


if __name__ == "__main__":
    main()
