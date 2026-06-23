#!/usr/bin/env python3
"""
generate_sample_pcap.py
────────────────────────
Creates a realistic synthetic .pcap file for testing packet_analyzer.py
without needing root/admin privileges or a live network.

Simulates a typical browsing session:
  ARP resolution → DNS query → HTTP GET → HTTPS handshake → ICMP ping
"""

try:
    from scapy.all import (
        Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR,
        Raw, wrpcap
    )
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    raise SystemExit(1)

import os

PCAP_PATH = os.path.join(os.path.dirname(__file__), "sample_capture.pcap")

# ── Helpers ───────────────────────────────────────────────────────────────────
CLIENT_MAC  = "aa:bb:cc:dd:ee:01"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
CLIENT_IP   = "192.168.1.100"
GATEWAY_IP  = "192.168.1.1"
SERVER_IP   = "93.184.216.34"   # example.com
DNS_SERVER  = "8.8.8.8"

eth_client  = Ether(src=CLIENT_MAC,  dst=GATEWAY_MAC)
eth_gateway = Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)

packets = []

# ── 1. ARP: who has 192.168.1.1? ─────────────────────────────────────────────
arp_req = (
    Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") /
    ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT_IP, pdst=GATEWAY_IP)
)
arp_rep = (
    Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) /
    ARP(op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP)
)
packets += [arp_req, arp_rep]

# ── 2. DNS: resolve example.com ───────────────────────────────────────────────
dns_query = (
    eth_client /
    IP(src=CLIENT_IP, dst=DNS_SERVER, ttl=64) /
    UDP(sport=54321, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com."))
)
dns_resp = (
    eth_gateway /
    IP(src=DNS_SERVER, dst=CLIENT_IP, ttl=128) /
    UDP(sport=53, dport=54321) /
    DNS(
        id=dns_query[DNS].id,
        qr=1, aa=0, ra=1, qdcount=1, ancount=1,
        qd=DNSQR(qname="example.com."),
        an=DNSRR(rrname="example.com.", type="A", ttl=3600, rdata=SERVER_IP)
    )
)
packets += [dns_query, dns_resp]

# ── 3. HTTP: 3-way handshake + GET request ───────────────────────────────────
http_syn = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54400, dport=80, flags="S", seq=1000)
)
http_syn_ack = (
    eth_gateway /
    IP(src=SERVER_IP, dst=CLIENT_IP, ttl=53) /
    TCP(sport=80, dport=54400, flags="SA", seq=5000, ack=1001)
)
http_ack = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54400, dport=80, flags="A", seq=1001, ack=5001)
)
http_get = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54400, dport=80, flags="PA", seq=1001, ack=5001) /
    Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: NetScope/1.0\r\nAccept: */*\r\n\r\n")
)
http_resp = (
    eth_gateway /
    IP(src=SERVER_IP, dst=CLIENT_IP, ttl=53) /
    TCP(sport=80, dport=54400, flags="PA", seq=5001, ack=1150) /
    Raw(load=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1256\r\n\r\n<html><head><title>Example Domain</title></head><body><h1>Example Domain</h1></body></html>")
)
http_fin = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54400, dport=80, flags="FA", seq=1150, ack=5200)
)
packets += [http_syn, http_syn_ack, http_ack, http_get, http_resp, http_fin]

# ── 4. HTTPS: TLS ClientHello (simplified) ───────────────────────────────────
tls_syn = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54500, dport=443, flags="S", seq=2000)
)
tls_syn_ack = (
    eth_gateway /
    IP(src=SERVER_IP, dst=CLIENT_IP, ttl=53) /
    TCP(sport=443, dport=54500, flags="SA", seq=9000, ack=2001)
)
# Simulate TLS ClientHello bytes (first byte 0x16 = TLS handshake)
client_hello_bytes = bytes([
    0x16, 0x03, 0x01, 0x00, 0xF1,          # TLS Record Header
    0x01, 0x00, 0x00, 0xED,                 # Handshake: ClientHello
    0x03, 0x03,                             # TLS version 1.2
]) + b"\x00" * 32 + b"\x00\x20" + b"\xAB" * 32  # random + session id
tls_hello = (
    eth_client /
    IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
    TCP(sport=54500, dport=443, flags="PA", seq=2001, ack=9001) /
    Raw(load=client_hello_bytes)
)
packets += [tls_syn, tls_syn_ack, tls_hello]

# ── 5. ICMP: ping example.com ────────────────────────────────────────────────
for seq in range(1, 5):
    icmp_req = (
        eth_client /
        IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
        ICMP(type=8, code=0, id=1234, seq=seq) /
        Raw(load=b"NetScopeProbe" + bytes([seq]))
    )
    icmp_rep = (
        eth_gateway /
        IP(src=SERVER_IP, dst=CLIENT_IP, ttl=117) /
        ICMP(type=0, code=0, id=1234, seq=seq) /
        Raw(load=b"NetScopeProbe" + bytes([seq]))
    )
    packets += [icmp_req, icmp_rep]

# ── 6. Extra DNS queries (simulate browsing) ──────────────────────────────────
for domain in ["google.com.", "github.com.", "api.example.com."]:
    pkt = (
        eth_client /
        IP(src=CLIENT_IP, dst=DNS_SERVER, ttl=64) /
        UDP(sport=54000, dport=53) /
        DNS(rd=1, qd=DNSQR(qname=domain))
    )
    packets.append(pkt)

# ── 7. UDP data burst ─────────────────────────────────────────────────────────
for i in range(5):
    udp_pkt = (
        eth_client /
        IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) /
        UDP(sport=5000 + i, dport=9000) /
        Raw(load=f"UDP payload data segment {i}".encode())
    )
    packets.append(udp_pkt)

# ── Write PCAP ────────────────────────────────────────────────────────────────
wrpcap(PCAP_PATH, packets)
print(f"[+] Generated {len(packets)} packets → {PCAP_PATH}")
print("[+] Test with:")
print(f"      python src/packet_analyzer.py --pcap {PCAP_PATH}")
print(f"      python src/packet_analyzer.py --pcap {PCAP_PATH} --compact")
print(f"      python src/packet_analyzer.py --pcap {PCAP_PATH} --filter DNS")
