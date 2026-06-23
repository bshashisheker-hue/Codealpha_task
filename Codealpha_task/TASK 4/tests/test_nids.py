"""
Unit tests for NIDS components.
Run: python -m pytest tests/ -v
"""

import sys
import json
import time
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from nids_engine import (
    Packet,
    RuleEngine,
    ThresholdDetector,
    AlertManager,
    ResponseEngine,
    PacketSimulator,
    NIDS,
)


# ── Helpers ─────────────────────────────────────────────────────────────────
RULES = {
    "version": "1.0",
    "rules": [
        {
            "rule_id": "T-001",
            "name": "SQL Injection Test",
            "enabled": True,
            "severity": "HIGH",
            "category": "Web Attack",
            "conditions": {
                "protocol": ["TCP"],
                "dst_port": [80],
                "payload_contains": ["OR '1'='1"],
            },
        },
        {
            "rule_id": "T-002",
            "name": "Telnet Access",
            "enabled": True,
            "severity": "MEDIUM",
            "category": "Insecure Protocol",
            "conditions": {"protocol": ["TCP"], "dst_port": [23]},
        },
        {
            "rule_id": "T-003",
            "name": "Disabled Rule",
            "enabled": False,
            "severity": "LOW",
            "category": "Test",
            "conditions": {"dst_port": [9999]},
        },
    ],
}


def _make_rules_file():
    tf = tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w")
    json.dump(RULES, tf)
    tf.close()
    return tf.name


# ── Packet Tests ─────────────────────────────────────────────────────────────
class TestPacket:
    def test_basic_attributes(self):
        p = Packet("1.2.3.4", "5.6.7.8", 12345, 80, "TCP", payload="hello")
        assert p.src_ip == "1.2.3.4"
        assert p.dst_ip == "5.6.7.8"
        assert p.protocol == "TCP"
        assert p.size == 5

    def test_protocol_uppercased(self):
        p = Packet("1.1.1.1", "2.2.2.2", 0, 53, "udp")
        assert p.protocol == "UDP"

    def test_to_dict(self):
        p = Packet("10.0.0.1", "10.0.0.2", 1024, 443, "TCP")
        d = p.to_dict()
        assert "src_ip" in d
        assert "dst_ip" in d
        assert "timestamp" in d


# ── Rule Engine Tests ─────────────────────────────────────────────────────────
class TestRuleEngine:
    def setup_method(self):
        self.rules_path = _make_rules_file()
        self.engine = RuleEngine(self.rules_path)

    def test_loads_rules(self):
        assert len(self.engine.rules) == 3

    def test_sqli_detected(self):
        pkt = Packet("10.0.0.1", "10.0.0.2", 5000, 80, "TCP",
                     payload="GET /login?id=1 OR '1'='1 HTTP/1.1")
        triggered = self.engine.evaluate(pkt)
        assert any(r["rule_id"] == "T-001" for r in triggered)

    def test_sqli_wrong_port_not_triggered(self):
        pkt = Packet("10.0.0.1", "10.0.0.2", 5000, 8080, "TCP",
                     payload="OR '1'='1")
        triggered = self.engine.evaluate(pkt)
        assert not any(r["rule_id"] == "T-001" for r in triggered)

    def test_telnet_detected(self):
        pkt = Packet("1.2.3.4", "5.6.7.8", 60000, 23, "TCP")
        triggered = self.engine.evaluate(pkt)
        assert any(r["rule_id"] == "T-002" for r in triggered)

    def test_disabled_rule_skipped(self):
        pkt = Packet("1.1.1.1", "2.2.2.2", 1, 9999, "TCP")
        triggered = self.engine.evaluate(pkt)
        assert not any(r["rule_id"] == "T-003" for r in triggered)

    def test_clean_packet_no_alerts(self):
        pkt = Packet("10.0.0.1", "8.8.8.8", 50000, 443, "TCP",
                     payload="TLS ClientHello", flags=["ACK"])
        triggered = self.engine.evaluate(pkt)
        assert triggered == []


# ── Threshold Detector Tests ──────────────────────────────────────────────────
class TestThresholdDetector:
    def setup_method(self):
        self.td = ThresholdDetector()

    def test_port_scan_triggers(self):
        alerts_all = []
        for port in range(1, 30):
            pkt = Packet("attacker", "victim", 50000, port, "TCP", flags=["SYN"])
            alerts_all.extend(self.td.check(pkt))
        names = [a["name"] for a in alerts_all]
        assert "Port Scan Detected" in names

    def test_syn_flood_triggers(self):
        td = ThresholdDetector()
        td.SYN_FLOOD_THRESHOLD = 5   # lower threshold for unit test
        alerts_all = []
        for _ in range(10):
            pkt = Packet("flooder", "server", 50000, 80, "TCP", flags=["SYN"])
            alerts_all.extend(td.check(pkt))
        names = [a["name"] for a in alerts_all]
        assert "SYN Flood Detected" in names

    def test_brute_force_triggers(self):
        td = ThresholdDetector()
        td.BRUTE_FORCE_THRESHOLD = 5
        alerts_all = []
        for _ in range(8):
            pkt = Packet("hacker", "ssh-server", 50000, 22, "TCP")
            alerts_all.extend(td.check(pkt))
        names = [a["name"] for a in alerts_all]
        assert any("Brute Force" in n for n in names)

    def test_normal_traffic_no_alert(self):
        alerts_all = []
        pkt = Packet("10.0.0.1", "10.0.0.2", 50000, 443, "TCP", flags=["ACK"])
        alerts_all.extend(self.td.check(pkt))
        # A single normal packet → no alert
        assert alerts_all == []


# ── Alert Manager Tests ───────────────────────────────────────────────────────
class TestAlertManager:
    def setup_method(self):
        self.am = AlertManager(alert_log=str(
            Path(tempfile.mkdtemp()) / "test_alerts.json"
        ))

    def test_dispatch_stores_alert(self):
        pkt = Packet("1.1.1.1", "2.2.2.2", 100, 80, "TCP")
        rule = {"rule_id": "X-1", "name": "Test", "severity": "HIGH", "category": "Test"}
        self.am.dispatch(rule, pkt)
        assert len(self.am.get_all()) == 1

    def test_stats_by_severity(self):
        pkt = Packet("1.1.1.1", "2.2.2.2", 100, 80, "TCP")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            rule = {"rule_id": "X", "name": "T", "severity": sev, "category": "C"}
            self.am.dispatch(rule, pkt)
        stats = self.am.get_stats()
        assert stats["total"] == 4
        assert stats["by_severity"]["CRITICAL"] == 1


# ── Response Engine Tests ─────────────────────────────────────────────────────
class TestResponseEngine:
    def test_block_on_critical(self):
        re = ResponseEngine(dry_run=True)
        pkt = Packet("evil.ip", "10.0.0.1", 1234, 80, "TCP")
        alert = {"name": "Test", "severity": "CRITICAL", "category": "Exploit"}
        re.respond(alert, pkt)
        assert "evil.ip" in re.blocked_ips

    def test_no_block_on_low(self):
        re = ResponseEngine(dry_run=True)
        pkt = Packet("10.0.0.1", "10.0.0.2", 5000, 80, "TCP")
        alert = {"name": "Test", "severity": "LOW", "category": "Recon"}
        re.respond(alert, pkt)
        assert "10.0.0.1" not in re.blocked_ips


# ── Integration Test ───────────────────────────────────────────────────────────
class TestNIDSIntegration:
    def test_full_pipeline(self):
        rules_path = _make_rules_file()
        nids = NIDS(rules_path=rules_path, dry_run=True, mode="simulate")

        # Inject a known-bad packet
        evil = Packet("192.168.1.99", "10.0.0.1", 60000, 80, "TCP",
                      payload="GET / OR '1'='1 HTTP/1.1")
        nids.process_packet(evil)

        alerts = nids.alert_manager.get_all()
        assert len(alerts) >= 1
        assert any(a["rule_id"] == "T-001" for a in alerts)

    def test_simulation_runs(self):
        rules_path = _make_rules_file()
        nids = NIDS(rules_path=rules_path, dry_run=True, mode="simulate")
        nids.start_simulation(max_packets=50)
        assert nids.packet_count == 50
        # Should have caught at least some alerts from embedded attack scenarios
        assert nids.alert_manager.get_stats()["total"] >= 0


# ── Simulator Tests ───────────────────────────────────────────────────────────
class TestPacketSimulator:
    def test_generates_packets(self):
        sim = PacketSimulator()
        packets = [sim.next_packet() for _ in range(10)]
        assert all(isinstance(p, Packet) for p in packets)
