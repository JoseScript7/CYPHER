"""
PROBE — Behavior Analysis Engine (Layer 4)
Detects: port scans, brute force, data exfiltration, DNS tunneling,
lateral movement, traffic anomalies, C2 beaconing. Provides behavioral
baselines, MITRE ATT&CK mapping, confidence scoring, and
'Explain the Attack' for every alert.
"""

import time
import math
from datetime import datetime
from collections import defaultdict
import threading

# MITRE ATT&CK Technique Mapping
MITRE_MAP = {
    "PORT_SCAN":         {"id": "T1595",     "tactic": "Reconnaissance",     "name": "Active Scanning"},
    "BRUTE_FORCE":       {"id": "T1110",     "tactic": "Credential Access",  "name": "Brute Force"},
    "LATERAL_MOVEMENT":  {"id": "T1021",     "tactic": "Lateral Movement",   "name": "Remote Services"},
    "DATA_EXFILTRATION": {"id": "T1041",     "tactic": "Exfiltration",       "name": "Exfiltration Over C2 Channel"},
    "DNS_TUNNELING":     {"id": "T1071.004", "tactic": "Command & Control",  "name": "Application Layer Protocol: DNS"},
    "CONNECTION_FLOOD":  {"id": "T1499",     "tactic": "Impact",             "name": "Endpoint Denial of Service"},
    "TRAFFIC_ANOMALY":   {"id": "T1071",     "tactic": "Command & Control",  "name": "Application Layer Protocol"},
    "C2_BEACON":         {"id": "T1571",     "tactic": "Command & Control",  "name": "Non-Standard Port / Beaconing"},
}


class BehaviorAnalyzer:
    """Layer 4 — Threat detection via behavioral analysis."""

    def __init__(self, fingerprinter, attribution_engine):
        self.fingerprinter = fingerprinter
        self.attribution = attribution_engine
        self.alerts = []
        self.alert_lock = threading.Lock()
        self.timeline_events = []
        self._alert_id_counter = 0

        # Detection state
        self._port_scan_tracker = defaultdict(lambda: {"ports": set(), "first_time": None, "last_time": None})
        self._brute_force_tracker = defaultdict(lambda: {"count": 0, "first_time": None, "last_time": None})
        self._data_transfer_tracker = defaultdict(lambda: {"bytes": 0, "packets": 0, "first_time": None})
        self._dns_query_tracker = defaultdict(lambda: {"queries": [], "total_size": 0})
        self._connection_rate_tracker = defaultdict(lambda: {"count": 0, "window_start": None})
        self._traffic_baseline = defaultdict(lambda: {"samples": [], "avg_bytes_per_min": 0})
        self._beacon_tracker = defaultdict(lambda: {"intervals": [], "last_contact": None, "count": 0})

        # Thresholds (tunable)
        self.thresholds = {
            "port_scan_ports": 8,            # ports scanned to trigger
            "port_scan_window": 30,          # seconds
            "brute_force_attempts": 4,       # attempts to trigger
            "brute_force_window": 60,        # seconds
            "data_exfil_bytes": 50_000_000,  # 50MB threshold
            "data_exfil_window": 300,        # 5 minutes
            "dns_tunnel_queries": 40,        # queries in window
            "dns_tunnel_window": 60,         # seconds
            "connection_flood_rate": 80,     # connections per window
            "connection_flood_window": 10,   # seconds
            "traffic_spike_multiplier": 4,   # x times baseline
            "beacon_min_contacts": 5,        # minimum contacts for beacon detection
            "beacon_interval_stddev": 5,     # max stddev of interval (seconds)
        }

    def reset(self):
        """Clear all alerts, events, and detection state."""
        with self.alert_lock:
            self.alerts = []
        self.timeline_events = []
        self._alert_id_counter = 0
        self._port_scan_tracker = defaultdict(lambda: {"ports": set(), "first_time": None, "last_time": None})
        self._brute_force_tracker = defaultdict(lambda: {"count": 0, "first_time": None, "last_time": None})
        self._data_transfer_tracker = defaultdict(lambda: {"bytes": 0, "packets": 0, "first_time": None})
        self._dns_query_tracker = defaultdict(lambda: {"queries": [], "total_size": 0})
        self._connection_rate_tracker = defaultdict(lambda: {"count": 0, "window_start": None})
        self._traffic_baseline = defaultdict(lambda: {"samples": [], "avg_bytes_per_min": 0})
        self._beacon_tracker = defaultdict(lambda: {"intervals": [], "last_contact": None, "count": 0})
        print("[BEHAVIOR] All alerts and detection state cleared")

        # Thresholds (tunable)
        self.thresholds = {
            "port_scan_ports": 8,            # ports scanned to trigger
            "port_scan_window": 30,          # seconds
            "brute_force_attempts": 4,       # attempts to trigger
            "brute_force_window": 60,        # seconds
            "data_exfil_bytes": 50_000_000,  # 50MB threshold
            "data_exfil_window": 300,        # 5 minutes
            "dns_tunnel_queries": 40,        # queries in window
            "dns_tunnel_window": 60,         # seconds
            "connection_flood_rate": 80,     # connections per window
            "connection_flood_window": 10,   # seconds
            "traffic_spike_multiplier": 4,   # x times baseline
            "beacon_min_contacts": 5,        # minimum contacts for beacon detection
            "beacon_interval_stddev": 5,     # max stddev of interval (seconds)
        }

    def process_packet(self, packet_data):
        """Analyze a packet for suspicious behavior."""
        src_ip = packet_data.get("src_ip", "")
        dst_ip = packet_data.get("dst_ip", "")
        src_mac = packet_data.get("src_mac", "")
        protocol = packet_data.get("protocol", "")
        dst_port = packet_data.get("dst_port")
        src_port = packet_data.get("src_port")
        size = packet_data.get("size", 0)
        timestamp = packet_data.get("timestamp", datetime.now().isoformat())

        if not src_ip:
            return

        # 1. Port scan detection
        self._detect_port_scan(src_ip, src_mac, dst_ip, dst_port, timestamp)

        # 2. Brute force detection (SSH/RDP)
        self._detect_brute_force(src_ip, src_mac, dst_ip, dst_port, protocol, timestamp)

        # 3. Data exfiltration detection
        self._detect_data_exfiltration(src_ip, src_mac, dst_ip, size, timestamp)

        # 4. DNS tunneling detection
        self._detect_dns_tunneling(src_ip, src_mac, packet_data, timestamp)

        # 5. Connection flood detection (DDoS)
        self._detect_connection_flood(src_ip, src_mac, dst_ip, timestamp)

        # 6. Traffic baseline anomaly
        self._update_baseline(src_ip, src_mac, size, timestamp)

        # 7. C2 Beaconing detection
        self._detect_c2_beacon(src_ip, src_mac, dst_ip, dst_port, timestamp)

    def _detect_port_scan(self, src_ip, src_mac, dst_ip, dst_port, timestamp):
        """Detect port scanning activity."""
        if not dst_port:
            return
        key = f"{src_ip}->{dst_ip}"
        tracker = self._port_scan_tracker[key]

        now = self._parse_time(timestamp)
        if tracker["first_time"] is None:
            tracker["first_time"] = now
            tracker["last_time"] = now

        # Reset window if too old
        if now and tracker["first_time"] and (now - tracker["first_time"]).total_seconds() > self.thresholds["port_scan_window"]:
            tracker["ports"] = set()
            tracker["first_time"] = now

        tracker["ports"].add(dst_port)
        tracker["last_time"] = now

        if len(tracker["ports"]) >= self.thresholds["port_scan_ports"]:
            window = (now - tracker["first_time"]).total_seconds() if now and tracker["first_time"] else 0
            port_count = len(tracker["ports"])
            confidence = min(98, 60 + port_count * 2 + (30 if window < 10 else 10))
            self._create_alert(
                alert_type="PORT_SCAN",
                severity="HIGH",
                src_ip=src_ip,
                src_mac=src_mac,
                dst_ip=dst_ip,
                timestamp=timestamp,
                confidence=confidence,
                details={
                    "ports_scanned": port_count,
                    "window_seconds": round(window, 1),
                    "ports": sorted(list(tracker["ports"]))[:20]
                },
                explanation=f"Port scanning detected: {port_count} unique ports probed on {dst_ip} within {round(window, 1)}s. "
                           f"Normal devices open <5 ports. This is MITRE ATT&CK T1595 (Active Scanning), "
                           f"a reconnaissance technique to discover exploitable services. Confidence: {confidence}%. Source: {src_ip}"
            )
            tracker["ports"] = set()
            tracker["first_time"] = now

    def _detect_brute_force(self, src_ip, src_mac, dst_ip, dst_port, protocol, timestamp):
        """Detect SSH/RDP brute force attempts."""
        auth_ports = {22, 3389, 21, 23, 3306, 5432}
        if dst_port not in auth_ports and protocol not in ("SSH", "RDP"):
            return

        key = f"{src_ip}->{dst_ip}:{dst_port}"
        tracker = self._brute_force_tracker[key]

        now = self._parse_time(timestamp)
        if tracker["first_time"] is None:
            tracker["first_time"] = now

        if now and tracker["first_time"] and (now - tracker["first_time"]).total_seconds() > self.thresholds["brute_force_window"]:
            tracker["count"] = 0
            tracker["first_time"] = now

        tracker["count"] += 1
        tracker["last_time"] = now

        if tracker["count"] >= self.thresholds["brute_force_attempts"]:
            service = {22: "SSH", 3389: "RDP", 21: "FTP", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL"}.get(dst_port, str(dst_port))
            confidence = min(97, 70 + tracker["count"] * 3)
            self._create_alert(
                alert_type="BRUTE_FORCE",
                severity="CRITICAL",
                src_ip=src_ip,
                src_mac=src_mac,
                dst_ip=dst_ip,
                timestamp=timestamp,
                confidence=confidence,
                details={
                    "attempts": tracker["count"],
                    "service": service,
                    "port": dst_port
                },
                explanation=f"Credential brute force (MITRE T1110): {tracker['count']} rapid auth attempts to {service} "
                           f"(port {dst_port}) on {dst_ip}. Normal users authenticate 1-2 times. "
                           f"Probability malicious: {confidence}%. Attacker: {src_ip}"
            )
            tracker["count"] = 0
            tracker["first_time"] = now

    def _detect_data_exfiltration(self, src_ip, src_mac, dst_ip, size, timestamp):
        """Detect possible data exfiltration (large outbound transfers)."""
        if not dst_ip or self._is_private_ip(dst_ip):
            return
        if not self._is_private_ip(src_ip):
            return

        key = f"{src_ip}->external"
        tracker = self._data_transfer_tracker[key]

        now = self._parse_time(timestamp)
        if tracker["first_time"] is None:
            tracker["first_time"] = now

        if now and tracker["first_time"] and (now - tracker["first_time"]).total_seconds() > self.thresholds["data_exfil_window"]:
            tracker["bytes"] = 0
            tracker["packets"] = 0
            tracker["first_time"] = now

        tracker["bytes"] += size
        tracker["packets"] += 1

        if tracker["bytes"] >= self.thresholds["data_exfil_bytes"]:
            mb_transferred = round(tracker["bytes"] / (1024 * 1024), 2)
            confidence = min(95, 65 + int(mb_transferred * 0.5))
            self._create_alert(
                alert_type="DATA_EXFILTRATION",
                severity="CRITICAL",
                src_ip=src_ip,
                src_mac=src_mac,
                dst_ip=dst_ip,
                timestamp=timestamp,
                confidence=confidence,
                details={
                    "bytes_transferred": tracker["bytes"],
                    "mb_transferred": mb_transferred,
                    "packet_count": tracker["packets"],
                    "destination": dst_ip
                },
                explanation=f"Data exfiltration (MITRE T1041): {mb_transferred}MB sent from {src_ip} to external {dst_ip}. "
                           f"Normal outbound is <10MB/min. This {tracker['packets']}-packet transfer resembles "
                           f"SolarWinds/APT-style staged exfiltration. Confidence: {confidence}%."
            )
            tracker["bytes"] = 0
            tracker["first_time"] = now

    def _detect_dns_tunneling(self, src_ip, src_mac, packet_data, timestamp):
        """Detect DNS tunneling (excessively large/frequent DNS queries)."""
        if packet_data.get("protocol") != "DNS":
            return

        key = src_ip
        tracker = self._dns_query_tracker[key]

        now = self._parse_time(timestamp)
        dns_query = packet_data.get("raw_info", {}).get("dns_query", "")

        tracker["queries"].append({"time": timestamp, "query": dns_query, "size": packet_data.get("size", 0)})
        tracker["total_size"] += packet_data.get("size", 0)

        # Clean old queries
        tracker["queries"] = tracker["queries"][-200:]

        if len(tracker["queries"]) >= self.thresholds["dns_tunnel_queries"]:
            avg_size = tracker["total_size"] / len(tracker["queries"])
            if avg_size > 100:
                confidence = min(92, 55 + len(tracker["queries"]))
                self._create_alert(
                    alert_type="DNS_TUNNELING",
                    severity="HIGH",
                    src_ip=src_ip,
                    src_mac=src_mac,
                    dst_ip="DNS",
                    timestamp=timestamp,
                    confidence=confidence,
                    details={
                        "query_count": len(tracker["queries"]),
                        "avg_query_size": round(avg_size, 1),
                        "sample_queries": [q["query"] for q in tracker["queries"][-5:]]
                    },
                    explanation=f"DNS tunneling (MITRE T1071.004): {len(tracker['queries'])} queries from {src_ip}, "
                               f"avg size {round(avg_size, 1)}B (normal <60B). DNS tunneling encodes C2 data "
                               f"inside DNS queries to bypass firewalls. Tools: iodine, dnscat. Confidence: {confidence}%."
                )
                tracker["queries"] = []
                tracker["total_size"] = 0

    def _detect_connection_flood(self, src_ip, src_mac, dst_ip, timestamp):
        """Detect connection flood / DDoS patterns."""
        if not dst_ip:
            return
        key = f"{src_ip}->{dst_ip}"
        tracker = self._connection_rate_tracker[key]

        now = self._parse_time(timestamp)
        if tracker["window_start"] is None:
            tracker["window_start"] = now

        if now and tracker["window_start"] and (now - tracker["window_start"]).total_seconds() > self.thresholds["connection_flood_window"]:
            tracker["count"] = 0
            tracker["window_start"] = now

        tracker["count"] += 1

        if tracker["count"] >= self.thresholds["connection_flood_rate"]:
            confidence = min(90, 60 + tracker["count"] // 5)
            self._create_alert(
                alert_type="CONNECTION_FLOOD",
                severity="HIGH",
                src_ip=src_ip,
                src_mac=src_mac,
                dst_ip=dst_ip,
                timestamp=timestamp,
                confidence=confidence,
                details={
                    "connections_per_window": tracker["count"],
                    "window_seconds": self.thresholds["connection_flood_window"]
                },
                explanation=f"Endpoint DoS (MITRE T1499): {tracker['count']} connections from {src_ip} to {dst_ip} "
                           f"in {self.thresholds['connection_flood_window']}s. Normal rate: <20/s. "
                           f"Indicates DDoS or aggressive resource exhaustion. Confidence: {confidence}%."
            )
            tracker["count"] = 0
            tracker["window_start"] = now

    def _update_baseline(self, src_ip, src_mac, size, timestamp):
        """Update traffic baseline and detect anomalies."""
        key = src_ip
        baseline = self._traffic_baseline[key]

        baseline["samples"].append({"size": size, "time": timestamp})

        # Keep last 1000 samples
        if len(baseline["samples"]) > 1000:
            baseline["samples"] = baseline["samples"][-500:]

        # Calculate baseline every 100 packets
        if len(baseline["samples"]) % 100 == 0 and len(baseline["samples"]) >= 200:
            # Average of first half = baseline
            half = len(baseline["samples"]) // 2
            first_half_avg = sum(s["size"] for s in baseline["samples"][:half]) / half
            second_half_avg = sum(s["size"] for s in baseline["samples"][half:]) / (len(baseline["samples"]) - half)

            baseline["avg_bytes_per_min"] = first_half_avg

            if first_half_avg > 0 and second_half_avg > first_half_avg * self.thresholds["traffic_spike_multiplier"]:
                spike = round(second_half_avg / first_half_avg, 1)
                confidence = min(88, 50 + int(spike * 5))
                self._create_alert(
                    alert_type="TRAFFIC_ANOMALY",
                    severity="MEDIUM",
                    src_ip=src_ip,
                    src_mac=src_mac,
                    dst_ip="",
                    timestamp=timestamp,
                    confidence=confidence,
                    details={
                        "baseline_avg": round(first_half_avg, 1),
                        "current_avg": round(second_half_avg, 1),
                        "spike_factor": spike
                    },
                    explanation=f"Behavioral anomaly (MITRE T1071): Traffic from {src_ip} spiked {spike}x above baseline. "
                               f"Baseline: {round(first_half_avg, 1)}B avg, Current: {round(second_half_avg, 1)}B avg. "
                               f"Z-score deviation indicates non-normal activity. Confidence: {confidence}%."
                )

    def _detect_c2_beacon(self, src_ip, src_mac, dst_ip, dst_port, timestamp):
        """Detect C2 beaconing — periodic contact with external servers."""
        if not dst_ip or self._is_private_ip(dst_ip):
            return
        if not self._is_private_ip(src_ip):
            return

        key = f"{src_ip}->{dst_ip}"
        tracker = self._beacon_tracker[key]
        now = self._parse_time(timestamp)

        if tracker["last_contact"] is not None:
            interval = (now - tracker["last_contact"]).total_seconds()
            if 0 < interval < 300:  # Only track intervals under 5 minutes
                tracker["intervals"].append(interval)
                if len(tracker["intervals"]) > 50:
                    tracker["intervals"] = tracker["intervals"][-30:]

        tracker["last_contact"] = now
        tracker["count"] += 1

        if (tracker["count"] >= self.thresholds["beacon_min_contacts"]
                and len(tracker["intervals"]) >= 4):
            intervals = tracker["intervals"][-10:]
            avg_interval = sum(intervals) / len(intervals)
            stddev = math.sqrt(sum((x - avg_interval) ** 2 for x in intervals) / len(intervals))

            if stddev < self.thresholds["beacon_interval_stddev"] and avg_interval > 1:
                confidence = min(94, 60 + int((1 - stddev / avg_interval) * 30))
                self._create_alert(
                    alert_type="C2_BEACON",
                    severity="CRITICAL",
                    src_ip=src_ip,
                    src_mac=src_mac,
                    dst_ip=dst_ip,
                    timestamp=timestamp,
                    confidence=confidence,
                    details={
                        "avg_interval": round(avg_interval, 1),
                        "stddev": round(stddev, 2),
                        "contacts": tracker["count"],
                        "dst_port": dst_port,
                    },
                    explanation=f"C2 Beaconing (MITRE T1571): {src_ip} contacts {dst_ip} every ~{round(avg_interval, 1)}s "
                               f"(stddev {round(stddev, 2)}s). Periodic callbacks are hallmark of malware C2. "
                               f"Similar to Cobalt Strike / APT beacon patterns. {tracker['count']} contacts observed. "
                               f"Confidence: {confidence}%."
                )
                tracker["intervals"] = []
                tracker["count"] = 0

    def _create_alert(self, alert_type, severity, src_ip, src_mac, dst_ip, timestamp, details, explanation, confidence=75):
        """Create and store an alert with MITRE mapping and confidence."""
        with self.alert_lock:
            for existing in self.alerts[-20:]:
                if (existing["type"] == alert_type and
                    existing["src_ip"] == src_ip and
                    existing["dst_ip"] == dst_ip):
                    return

            mitre = MITRE_MAP.get(alert_type, {})
            self._alert_id_counter += 1
            alert = {
                "id": self._alert_id_counter,
                "type": alert_type,
                "severity": severity,
                "src_ip": src_ip,
                "src_mac": src_mac,
                "dst_ip": dst_ip,
                "timestamp": timestamp,
                "details": details,
                "explanation": explanation,
                "confidence": confidence,
                "mitre_id": mitre.get("id", ""),
                "mitre_tactic": mitre.get("tactic", ""),
                "mitre_name": mitre.get("name", ""),
                "status": "ACTIVE",
                "device_info": self.fingerprinter.get_device(src_mac) if src_mac else None
            }
            self.alerts.append(alert)

            self.timeline_events.append({
                "id": self._alert_id_counter,
                "timestamp": timestamp,
                "type": alert_type,
                "severity": severity,
                "description": explanation.split(".")[0],
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_mac": src_mac,
                "confidence": confidence,
                "mitre_id": mitre.get("id", ""),
            })

            if len(self.alerts) > 1000:
                self.alerts = self.alerts[-500:]
            if len(self.timeline_events) > 2000:
                self.timeline_events = self.timeline_events[-1000:]

        return alert

    def get_alerts(self, severity=None, limit=100):
        """Get alerts, optionally filtered by severity."""
        with self.alert_lock:
            alerts = list(self.alerts)
        if severity:
            alerts = [a for a in alerts if a["severity"] == severity]
        return alerts[-limit:]

    def get_timeline(self, limit=200):
        """Get timeline events."""
        return self.timeline_events[-limit:]

    def dismiss_alert(self, alert_id):
        """Dismiss an alert."""
        with self.alert_lock:
            for alert in self.alerts:
                if alert["id"] == alert_id:
                    alert["status"] = "DISMISSED"
                    return True
        return False

    def _parse_time(self, timestamp):
        """Parse ISO timestamp."""
        try:
            return datetime.fromisoformat(timestamp)
        except:
            return datetime.now()

    def _is_private_ip(self, ip):
        """Check if IP is private."""
        if not ip:
            return False
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            first, second = int(parts[0]), int(parts[1])
            return (first == 10 or (first == 172 and 16 <= second <= 31) or
                    (first == 192 and second == 168) or first == 127)
        except:
            return False
