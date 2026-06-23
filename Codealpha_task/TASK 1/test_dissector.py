#!/usr/bin/env python3
"""
tests/test_dissector.py
────────────────────────
Unit tests for NetScope's PacketDissector and Stats classes.

Run:
    pip install scapy pytest
    pytest tests/test_dissector.py -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest

try:
    from scapy.all import (
        Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR, Raw
    )
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

skip_no_scapy = pytest.mark.skipif(not SCAPY_OK, reason="Scapy not installed")

if SCAPY_OK:
    from packet_analyzer import PacketDissector, Stats, port_service

# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def dissector():
    return PacketDissector(show_payload=True, max_payload=256)

# ── port_service ──────────────────────────────────────────────────────────────

def test_port_service_known():
    assert port_service(80)  == "HTTP"
    assert port_service(443) == "HTTPS"
    assert port_service(22)  == "SSH"
    assert port_service(53)  == "DNS"

def test_port_service_unknown():
    result = port_service(54321)
    assert result == "54321"

# ── PacketDissector ───────────────────────────────────────────────────────────

@skip_no_scapy
class TestDissectorTCP:
    def test_tcp_syn(self, dissector):
        pkt = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff") /
            IP(src="10.0.0.1", dst="10.0.0.2", ttl=64) /
            TCP(sport=54321, dport=80, flags="S", seq=100, window=65535)
        )
        info = dissector.dissect(pkt)
        assert info["protocol"]  in ("TCP", "HTTP")
        assert info["src_ip"]    == "10.0.0.1"
        assert info["dst_ip"]    == "10.0.0.2"
        assert info["src_port"]  == 54321
        assert info["dst_port"]  == 80
        assert "SYN" in info["tcp_flags"]
        assert info["ttl"]       == 64
        assert info["window"]    == 65535

    def test_tcp_http_protocol_detection(self, dissector):
        pkt = (
            Ether() / IP(src="1.2.3.4", dst="5.6.7.8") /
            TCP(dport=80, flags="PA") /
            Raw(load=b"GET / HTTP/1.1\r\nHost: test.com\r\n\r\n")
        )
        info = dissector.dissect(pkt)
        assert info["protocol"] == "HTTP"
        assert info["http_host"] == "test.com"

    def test_tcp_https_detection(self, dissector):
        pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=443, flags="S")
        info = dissector.dissect(pkt)
        assert info["protocol"] == "HTTPS"

    def test_tcp_flags_multiple(self, dissector):
        pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(flags="SA")
        info = dissector.dissect(pkt)
        assert "SYN" in info["tcp_flags"]
        assert "ACK" in info["tcp_flags"]

    def test_tcp_payload_extraction(self, dissector):
        payload = b"Hello, World!"
        pkt = (
            Ether() / IP(src="1.1.1.1", dst="2.2.2.2") /
            TCP(dport=9000, flags="PA") /
            Raw(load=payload)
        )
        info = dissector.dissect(pkt)
        assert "Hello, World!" in info["payload"]
        assert info["payload_hex"] == payload.hex()


@skip_no_scapy
class TestDissectorUDP:
    def test_udp_basic(self, dissector):
        pkt = (
            Ether() / IP(src="192.168.1.1", dst="8.8.8.8") /
            UDP(sport=12345, dport=53)
        )
        info = dissector.dissect(pkt)
        assert info["protocol"] in ("UDP", "DNS")
        assert info["src_port"] == 12345
        assert info["dst_port"] == 53

    def test_dns_query(self, dissector):
        pkt = (
            Ether() / IP(src="192.168.1.100", dst="8.8.8.8") /
            UDP(sport=54321, dport=53) /
            DNS(rd=1, qd=DNSQR(qname="example.com."))
        )
        info = dissector.dissect(pkt)
        assert info["protocol"] == "DNS"
        assert "example.com" in info["dns_query"]

    def test_dns_response(self, dissector):
        pkt = (
            Ether() / IP(src="8.8.8.8", dst="192.168.1.100") /
            UDP(sport=53, dport=54321) /
            DNS(
                qr=1, ra=1,
                qd=DNSQR(qname="example.com."),
                an=DNSRR(rrname="example.com.", rdata="93.184.216.34")
            )
        )
        info = dissector.dissect(pkt)
        assert info["protocol"] == "DNS"
        assert "93.184.216.34" in info["dns_resp"]


@skip_no_scapy
class TestDissectorICMP:
    def test_icmp_echo_request(self, dissector):
        pkt = (
            Ether() / IP(src="192.168.1.1", dst="8.8.8.8", ttl=64) /
            ICMP(type=8, code=0)
        )
        info = dissector.dissect(pkt)
        assert info["protocol"]  == "ICMP"
        assert info["icmp_type"] == 8
        assert info["icmp_code"] == 0

    def test_icmp_echo_reply(self, dissector):
        pkt = Ether() / IP(src="8.8.8.8", dst="192.168.1.1") / ICMP(type=0)
        info = dissector.dissect(pkt)
        assert info["icmp_type"] == 0


@skip_no_scapy
class TestDissectorARP:
    def test_arp_request(self, dissector):
        pkt = (
            Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff") /
            ARP(op=1, psrc="192.168.1.2", pdst="192.168.1.1")
        )
        info = dissector.dissect(pkt)
        assert info["protocol"] == "ARP"
        assert info["arp_op"]   == "request"
        assert info["src_ip"]   == "192.168.1.2"
        assert info["dst_ip"]   == "192.168.1.1"

    def test_arp_reply(self, dissector):
        pkt = (
            Ether() /
            ARP(op=2, hwsrc="aa:bb:cc:00:00:01",
                psrc="192.168.1.1", pdst="192.168.1.2")
        )
        info = dissector.dissect(pkt)
        assert info["arp_op"] == "reply"


# ── Stats ─────────────────────────────────────────────────────────────────────

class TestStats:
    def _make_info(self, proto="TCP", src="1.1.1.1", dst="2.2.2.2",
                   sport=1234, dport=80, length=100, flags="SYN"):
        return {
            "protocol": proto, "src_ip": src, "dst_ip": dst,
            "src_port": sport, "dst_port": dport, "length": length,
            "tcp_flags": flags, "dns_query": None, "http_host": None,
        }

    def test_packet_count(self):
        s = Stats()
        for _ in range(5):
            s.update(self._make_info())
        assert s.total == 5

    def test_byte_accounting(self):
        s = Stats()
        s.update(self._make_info(length=200))
        s.update(self._make_info(length=300))
        assert s.total_bytes == 500

    def test_protocol_counter(self):
        s = Stats()
        s.update(self._make_info(proto="TCP"))
        s.update(self._make_info(proto="TCP"))
        s.update(self._make_info(proto="UDP"))
        assert s.protocols["TCP"] == 2
        assert s.protocols["UDP"] == 1

    def test_top_talkers(self):
        s = Stats()
        for _ in range(3):
            s.update(self._make_info(src="10.0.0.1"))
        s.update(self._make_info(src="10.0.0.2"))
        top = s.src_ips.most_common(1)
        assert top[0][0] == "10.0.0.1"
        assert top[0][1] == 3

    def test_dns_query_tracking(self):
        s = Stats()
        info = self._make_info(proto="DNS")
        info["dns_query"] = "google.com"
        s.update(info)
        assert "google.com" in s.dns_queries

    def test_session_tracking(self):
        s = Stats()
        s.update(self._make_info(src="10.0.0.1", dst="10.0.0.2", proto="TCP", length=500))
        s.update(self._make_info(src="10.0.0.1", dst="10.0.0.2", proto="TCP", length=300))
        key = ("10.0.0.1", "10.0.0.2", "TCP")
        assert s.sessions[key] == 800


# ── Run directly ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    pytest.main([__file__, "-v"])
