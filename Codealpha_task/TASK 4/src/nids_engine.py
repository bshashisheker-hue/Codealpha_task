"""
NIDS Engine - Core packet capture and analysis module
Supports live capture (requires root + scapy) and pcap simulation mode
"""

import json
import time
import random
import threading
import logging
from datetime import datetime
from pathlib import Path
from collections import defaultdict, deque

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler("logs/nids.log"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("NIDS-Engine")


# ---------------------------------------------------------------------------
# Packet representation (used in both live and simulation modes)
# ---------------------------------------------------------------------------
class Packet:
    """Lightweight packet abstraction."""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol,
                 payload="", flags=None, timestamp=None):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol.upper()
        self.payload = payload
        self.flags = flags or []
        self.timestamp = timestamp or datetime.now().isoformat()
        self.size = len(payload)

    def to_dict(self):
        return self.__dict__

    def __repr__(self):
        return (f"<Packet {self.protocol} {self.src_ip}:{self.src_port}"
                f" -> {self.dst_ip}:{self.dst_port}>")


# ---------------------------------------------------------------------------
# Rule Engine
# ---------------------------------------------------------------------------
class RuleEngine:
    """Loads and evaluates detection rules."""

    def __init__(self, rules_path: str = "rules/rules.json"):
        self.rules = []
        self.load_rules(rules_path)

    def load_rules(self, path: str):
        rules_file = Path(path)
        if not rules_file.exists():
            logger.warning(f"Rules file not found: {path}")
            return
        with open(rules_file) as f:
            data = json.load(f)
        self.rules = data.get("rules", [])
        logger.info(f"Loaded {len(self.rules)} detection rules from {path}")

    def evaluate(self, packet: Packet) -> list[dict]:
        """Return list of triggered rules for the given packet."""
        triggered = []
        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            if self._matches(rule, packet):
                triggered.append(rule)
        return triggered

    def _matches(self, rule: dict, pkt: Packet) -> bool:
        conditions = rule.get("conditions", {})

        # Protocol check
        if "protocol" in conditions:
            if pkt.protocol not in [p.upper() for p in conditions["protocol"]]:
                return False

        # Port check
        if "dst_port" in conditions:
            if pkt.dst_port not in conditions["dst_port"]:
                return False

        # Source port
        if "src_port" in conditions:
            if pkt.src_port not in conditions["src_port"]:
                return False

        # Payload signatures
        if "payload_contains" in conditions:
            payload_lower = pkt.payload.lower()
            for sig in conditions["payload_contains"]:
                if sig.lower() not in payload_lower:
                    return False

        # TCP flags
        if "flags" in conditions:
            required_flags = set(conditions["flags"])
            if not required_flags.issubset(set(pkt.flags)):
                return False

        return True


# ---------------------------------------------------------------------------
# Threshold / Stateful Detection (port scan, flood detection)
# ---------------------------------------------------------------------------
class ThresholdDetector:
    """Detects rate-based anomalies: port scans, SYN floods, brute force."""

    def __init__(self):
        # {src_ip: deque of timestamps}
        self._syn_table: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        # {src_ip: set of dst_ports}
        self._port_scan_table: dict[str, set] = defaultdict(set)
        # {(src_ip, dst_ip, dst_port): deque of timestamps}
        self._login_table: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=100))

        self.SYN_FLOOD_THRESHOLD = 100   # SYNs per second
        self.PORT_SCAN_THRESHOLD = 20    # distinct ports in 5 s
        self.BRUTE_FORCE_THRESHOLD = 10  # login attempts per 30 s

    def check(self, packet: Packet) -> list[dict]:
        alerts = []
        now = time.time()

        # SYN Flood detection
        if packet.protocol == "TCP" and "SYN" in packet.flags and "ACK" not in packet.flags:
            q = self._syn_table[packet.src_ip]
            q.append(now)
            # Keep only last 1 second
            while q and now - q[0] > 1.0:
                q.popleft()
            if len(q) >= self.SYN_FLOOD_THRESHOLD:
                alerts.append({
                    "rule_id": "THRESHOLD-001",
                    "name": "SYN Flood Detected",
                    "severity": "CRITICAL",
                    "category": "DoS",
                    "description": (
                        f"SYN flood from {packet.src_ip}: "
                        f"{len(q)} SYNs/sec (threshold={self.SYN_FLOOD_THRESHOLD})"
                    ),
                })

        # Port Scan detection
        self._port_scan_table[packet.src_ip].add(packet.dst_port)
        if len(self._port_scan_table[packet.src_ip]) >= self.PORT_SCAN_THRESHOLD:
            alerts.append({
                "rule_id": "THRESHOLD-002",
                "name": "Port Scan Detected",
                "severity": "HIGH",
                "category": "Reconnaissance",
                "description": (
                    f"Port scan from {packet.src_ip}: "
                    f"{len(self._port_scan_table[packet.src_ip])} distinct ports probed"
                ),
            })
            # Reset to avoid repeating every packet
            self._port_scan_table[packet.src_ip] = set()

        # Brute-force detection (SSH/FTP/Telnet)
        if packet.dst_port in (22, 21, 23):
            key = (packet.src_ip, packet.dst_ip, packet.dst_port)
            q = self._login_table[key]
            q.append(now)
            while q and now - q[0] > 30.0:
                q.popleft()
            if len(q) >= self.BRUTE_FORCE_THRESHOLD:
                svc = {22: "SSH", 21: "FTP", 23: "Telnet"}.get(packet.dst_port, "Unknown")
                alerts.append({
                    "rule_id": "THRESHOLD-003",
                    "name": f"{svc} Brute Force Detected",
                    "severity": "HIGH",
                    "category": "Credential Attack",
                    "description": (
                        f"Brute force attack on {svc} from {packet.src_ip} "
                        f"to {packet.dst_ip}: {len(q)} attempts in 30s"
                    ),
                })
                self._login_table[key].clear()

        return alerts


# ---------------------------------------------------------------------------
# Alert Manager
# ---------------------------------------------------------------------------
class AlertManager:
    """Stores, formats, and dispatches alerts."""

    def __init__(self, alert_log: str = "logs/alerts.json"):
        self.alert_log = Path(alert_log)
        self.alert_log.parent.mkdir(parents=True, exist_ok=True)
        self.alerts: list[dict] = []
        self._lock = threading.Lock()

    def dispatch(self, alert: dict, packet: Packet):
        enriched = {
            "id": f"ALERT-{int(time.time()*1000)}",
            "timestamp": datetime.now().isoformat(),
            "rule_id": alert.get("rule_id", "UNKNOWN"),
            "name": alert.get("name", "Unnamed Alert"),
            "severity": alert.get("severity", "INFO"),
            "category": alert.get("category", "General"),
            "description": alert.get("description", ""),
            "src_ip": packet.src_ip,
            "dst_ip": packet.dst_ip,
            "src_port": packet.src_port,
            "dst_port": packet.dst_port,
            "protocol": packet.protocol,
        }
        with self._lock:
            self.alerts.append(enriched)
            self._persist(enriched)

        level = enriched["severity"]
        color = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
                 "MEDIUM": "\033[94m", "LOW": "\033[92m"}.get(level, "")
        reset = "\033[0m"
        logger.warning(
            f"{color}[{level}] {enriched['name']} | "
            f"{packet.src_ip} -> {packet.dst_ip}:{packet.dst_port} "
            f"({packet.protocol}){reset}"
        )

    def _persist(self, alert: dict):
        try:
            existing = []
            if self.alert_log.exists():
                with open(self.alert_log) as f:
                    existing = json.load(f)
            existing.append(alert)
            with open(self.alert_log, "w") as f:
                json.dump(existing, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to persist alert: {e}")

    def get_all(self) -> list[dict]:
        with self._lock:
            return list(self.alerts)

    def get_stats(self) -> dict:
        with self._lock:
            total = len(self.alerts)
            by_severity = defaultdict(int)
            by_category = defaultdict(int)
            for a in self.alerts:
                by_severity[a["severity"]] += 1
                by_category[a["category"]] += 1
            return {
                "total": total,
                "by_severity": dict(by_severity),
                "by_category": dict(by_category),
            }


# ---------------------------------------------------------------------------
# Response Engine
# ---------------------------------------------------------------------------
class ResponseEngine:
    """Automated response actions for confirmed threats."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.blocked_ips: set[str] = set()
        self.response_log: list[dict] = []

    def respond(self, alert: dict, packet: Packet):
        severity = alert.get("severity", "LOW")
        action = self._decide_action(severity, alert.get("category", ""))
        self._execute(action, packet, alert)

    def _decide_action(self, severity: str, category: str) -> str:
        if severity == "CRITICAL":
            return "BLOCK_IP"
        if severity == "HIGH" and category in ("DoS", "Credential Attack"):
            return "RATE_LIMIT"
        if severity in ("HIGH", "MEDIUM"):
            return "LOG_AND_ALERT"
        return "LOG"

    def _execute(self, action: str, packet: Packet, alert: dict):
        record = {
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "src_ip": packet.src_ip,
            "alert_name": alert.get("name"),
        }
        if action == "BLOCK_IP":
            if packet.src_ip not in self.blocked_ips:
                self.blocked_ips.add(packet.src_ip)
                cmd = f"iptables -I INPUT -s {packet.src_ip} -j DROP"
                if self.dry_run:
                    logger.info(f"[DRY-RUN] Would execute: {cmd}")
                else:
                    import subprocess
                    subprocess.run(cmd.split(), check=False)
                    logger.warning(f"BLOCKED IP: {packet.src_ip}")
                record["detail"] = f"IP blocked: {packet.src_ip}"

        elif action == "RATE_LIMIT":
            cmd = f"iptables -I INPUT -s {packet.src_ip} -m limit --limit 10/min -j ACCEPT"
            if self.dry_run:
                logger.info(f"[DRY-RUN] Would rate-limit: {packet.src_ip}")
            record["detail"] = f"Rate limited: {packet.src_ip}"

        elif action == "LOG_AND_ALERT":
            logger.warning(f"[ALERT] Suspicious activity from {packet.src_ip}: {alert.get('name')}")
            record["detail"] = "Logged and alerted"

        else:
            record["detail"] = "Logged only"

        self.response_log.append(record)


# ---------------------------------------------------------------------------
# Packet Simulator (for demo / CI environments without raw socket access)
# ---------------------------------------------------------------------------
ATTACK_SCENARIOS = [
    # Port scan
    *[Packet("192.168.1.50", "10.0.0.1", random.randint(40000, 65000), p, "TCP",
             flags=["SYN"]) for p in range(1, 35)],
    # SYN flood
    *[Packet("203.0.113.10", "10.0.0.5", random.randint(1024, 65535), 80, "TCP",
             flags=["SYN"]) for _ in range(120)],
    # SSH brute force
    *[Packet("45.33.32.156", "10.0.0.2", random.randint(1024, 65535), 22, "TCP",
             payload="SSH-2.0-OpenSSH_7.4") for _ in range(15)],
    # SQL injection probe
    Packet("192.168.100.5", "10.0.0.10", 54321, 80, "TCP",
           payload="GET /login?user=admin' OR '1'='1 HTTP/1.1"),
    Packet("192.168.100.5", "10.0.0.10", 54322, 80, "TCP",
           payload="POST /search?q=UNION SELECT * FROM users-- HTTP/1.1"),
    # XSS attempt
    Packet("10.10.10.10", "10.0.0.10", 60001, 80, "TCP",
           payload="GET /page?name=<script>alert(document.cookie)</script> HTTP/1.1"),
    # FTP anonymous login
    Packet("172.16.0.20", "10.0.0.3", 50000, 21, "TCP", payload="USER anonymous"),
    # DNS amplification
    *[Packet("198.51.100.1", "10.0.0.1", 53, 53, "UDP",
             payload="ANY isc.org") for _ in range(50)],
    # Normal traffic
    *[Packet(f"10.0.0.{i}", "8.8.8.8", random.randint(1024, 65535), 443, "TCP",
             payload="TLS ClientHello", flags=["SYN", "ACK"]) for i in range(1, 10)],
]


class PacketSimulator:
    """Generates a realistic mix of normal and attack traffic."""

    def __init__(self):
        self._scenarios = ATTACK_SCENARIOS[:]
        random.shuffle(self._scenarios)

    def next_packet(self) -> Packet:
        if self._scenarios:
            return self._scenarios.pop(0)
        # Generate random normal traffic once scenarios exhausted
        return Packet(
            src_ip=f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}",
            dst_ip=f"192.168.{random.randint(0, 1)}.{random.randint(1, 254)}",
            src_port=random.randint(1024, 65535),
            dst_port=random.choice([80, 443, 8080]),
            protocol=random.choice(["TCP", "UDP"]),
            payload="GET / HTTP/1.1",
            flags=["ACK"],
        )

    def __iter__(self):
        while True:
            yield self.next_packet()
            time.sleep(random.uniform(0.01, 0.05))


# ---------------------------------------------------------------------------
# NIDS Core
# ---------------------------------------------------------------------------
class NIDS:
    """Orchestrates packet capture, rule evaluation, and response."""

    def __init__(self, rules_path: str = "rules/rules.json",
                 dry_run: bool = True, mode: str = "simulate"):
        self.rule_engine = RuleEngine(rules_path)
        self.threshold_detector = ThresholdDetector()
        self.alert_manager = AlertManager()
        self.response_engine = ResponseEngine(dry_run=dry_run)
        self.mode = mode
        self.running = False
        self.packet_count = 0
        self._lock = threading.Lock()

    def process_packet(self, packet: Packet):
        with self._lock:
            self.packet_count += 1

        # 1. Signature-based detection
        triggered_rules = self.rule_engine.evaluate(packet)
        for rule in triggered_rules:
            self.alert_manager.dispatch(rule, packet)
            self.response_engine.respond(rule, packet)

        # 2. Threshold / behavioural detection
        threshold_alerts = self.threshold_detector.check(packet)
        for alert in threshold_alerts:
            self.alert_manager.dispatch(alert, packet)
            self.response_engine.respond(alert, packet)

    def start_simulation(self, max_packets: int = 300):
        logger.info("=" * 60)
        logger.info("  NIDS Started — Simulation Mode")
        logger.info("=" * 60)
        self.running = True
        simulator = PacketSimulator()
        count = 0
        for packet in simulator:
            if not self.running or count >= max_packets:
                break
            self.process_packet(packet)
            count += 1

        self.running = False
        self._print_summary()

    def start_live(self, interface: str = "eth0"):
        """Live capture using Scapy (requires root and scapy installed)."""
        try:
            from scapy.all import sniff, IP, TCP, UDP  # type: ignore
        except ImportError:
            logger.error("Scapy not installed. Run: pip install scapy")
            return

        logger.info(f"NIDS Started — Live Capture on {interface}")
        self.running = True

        def _callback(raw):
            if IP not in raw:
                return
            ip = raw[IP]
            proto = "TCP" if TCP in raw else "UDP" if UDP in raw else "OTHER"
            layer = raw[TCP] if TCP in raw else raw[UDP] if UDP in raw else None
            flags = []
            if layer and hasattr(layer, "flags"):
                flag_val = layer.flags
                if flag_val & 0x002:
                    flags.append("SYN")
                if flag_val & 0x010:
                    flags.append("ACK")
                if flag_val & 0x001:
                    flags.append("FIN")
                if flag_val & 0x004:
                    flags.append("RST")
            pkt = Packet(
                src_ip=ip.src,
                dst_ip=ip.dst,
                src_port=layer.sport if layer else 0,
                dst_port=layer.dport if layer else 0,
                protocol=proto,
                payload=str(bytes(raw[IP].payload))[:256],
                flags=flags,
            )
            self.process_packet(pkt)

        sniff(iface=interface, prn=_callback, store=False,
              stop_filter=lambda _: not self.running)

    def stop(self):
        self.running = False
        logger.info("NIDS stopped.")

    def _print_summary(self):
        stats = self.alert_manager.get_stats()
        logger.info("\n" + "=" * 60)
        logger.info("  NIDS Session Summary")
        logger.info("=" * 60)
        logger.info(f"  Packets analysed : {self.packet_count}")
        logger.info(f"  Total alerts     : {stats['total']}")
        logger.info(f"  By severity      : {stats['by_severity']}")
        logger.info(f"  By category      : {stats['by_category']}")
        logger.info(f"  IPs blocked      : {len(self.response_engine.blocked_ips)}")
        logger.info("=" * 60)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Network Intrusion Detection System")
    parser.add_argument("--mode", choices=["simulate", "live"], default="simulate",
                        help="Run mode: simulate (default) or live capture")
    parser.add_argument("--interface", default="eth0",
                        help="Network interface for live capture")
    parser.add_argument("--rules", default="rules/rules.json",
                        help="Path to rules JSON file")
    parser.add_argument("--packets", type=int, default=300,
                        help="Number of packets in simulation mode")
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="Dry-run mode (don't execute iptables commands)")
    args = parser.parse_args()

    nids = NIDS(rules_path=args.rules, dry_run=args.dry_run, mode=args.mode)

    if args.mode == "live":
        nids.start_live(interface=args.interface)
    else:
        nids.start_simulation(max_packets=args.packets)
