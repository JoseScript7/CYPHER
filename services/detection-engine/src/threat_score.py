"""
PROBE — Threat Score System (Layer 5)
Computes per-device risk scores (0-100) based on weighted factors.
Provides auto-response recommendations and device blocking.
"""

from datetime import datetime
from collections import defaultdict
import threading


class ThreatScorer:
    """Layer 5 — Risk scoring and automated response."""

    def __init__(self, fingerprinter, behavior_analyzer, attribution_engine):
        self.fingerprinter = fingerprinter
        self.behavior = behavior_analyzer
        self.attribution = attribution_engine
        self.device_scores = {}  # mac -> score data
        self.blocked_devices = set()  # blocked MACs
        self.block_log = []
        self._lock = threading.Lock()

        # Scoring weights
        self.weights = {
            "PORT_SCAN": 20,
            "BRUTE_FORCE": 30,
            "DATA_EXFILTRATION": 35,
            "DNS_TUNNELING": 25,
            "CONNECTION_FLOOD": 20,
            "TRAFFIC_ANOMALY": 15,
            "LATERAL_MOVEMENT": 25,
            "BAD_REPUTATION_CONTACT": 20,
        }

    def calculate_scores(self):
        """Calculate threat scores for all known devices."""
        alerts = self.behavior.get_alerts(limit=500)
        device_alerts = defaultdict(list)

        for alert in alerts:
            mac = alert.get("src_mac")
            if mac:
                device_alerts[mac].append(alert)

        with self._lock:
            for mac, device_alert_list in device_alerts.items():
                score = 0
                factors = []

                for alert in device_alert_list:
                    if alert["status"] == "DISMISSED":
                        continue
                    alert_type = alert["type"]
                    weight = self.weights.get(alert_type, 10)
                    score += weight
                    factors.append({
                        "type": alert_type,
                        "severity": alert["severity"],
                        "weight": weight,
                        "description": alert.get("explanation", "")[:100]
                    })

                # Cap at 100
                score = min(100, score)

                # Determine risk level and recommendation
                if score >= 95:
                    risk_level = "CRITICAL"
                    recommendation = "AUTO-BLOCK: Immediately isolate this device"
                elif score >= 85:
                    risk_level = "CRITICAL"
                    recommendation = "RECOMMEND BLOCK: Strong evidence of malicious activity"
                elif score >= 70:
                    risk_level = "HIGH"
                    recommendation = "FLAG: Suspicious activity detected — investigate immediately"
                elif score >= 40:
                    risk_level = "MEDIUM"
                    recommendation = "MONITOR: Some suspicious indicators present"
                elif score >= 15:
                    risk_level = "LOW"
                    recommendation = "WATCH: Minor anomalies detected"
                else:
                    risk_level = "SAFE"
                    recommendation = "No significant threats detected"

                device = self.fingerprinter.get_device(mac)
                self.device_scores[mac] = {
                    "mac": mac,
                    "score": score,
                    "risk_level": risk_level,
                    "recommendation": recommendation,
                    "factors": factors,
                    "alert_count": len(device_alert_list),
                    "device_info": device,
                    "is_blocked": mac in self.blocked_devices,
                    "last_updated": datetime.now().isoformat()
                }

        return self.get_all_scores()

    def get_score(self, mac):
        """Get threat score for a specific device."""
        with self._lock:
            return self.device_scores.get(mac, {
                "mac": mac,
                "score": 0,
                "risk_level": "SAFE",
                "recommendation": "No data available",
                "factors": [],
                "alert_count": 0,
                "is_blocked": mac in self.blocked_devices
            })

    def get_all_scores(self):
        """Get all device scores, sorted by risk."""
        with self._lock:
            scores = list(self.device_scores.values())
        scores.sort(key=lambda x: x["score"], reverse=True)
        return scores

    def get_average_score(self):
        """Get average threat score across all devices."""
        with self._lock:
            if not self.device_scores:
                return 0
            return round(sum(s["score"] for s in self.device_scores.values()) / len(self.device_scores), 1)

    def block_device(self, mac=None, ip=None, reason="Manual block"):
        """
        Block/quarantine a device. In demo mode, this simulates
        the block and logs the action. In production, this would
        execute iptables rules or switch port disabling.
        """
        target_mac = mac
        if not target_mac and ip:
            # Resolve IP to MAC
            target_mac = self.attribution.arp_table.get(ip)

        if not target_mac:
            return {"success": False, "message": "Could not resolve device"}

        self.blocked_devices.add(target_mac)
        device = self.fingerprinter.get_device(target_mac)
        ips = device.get("ips", []) if device else [ip or "unknown"]

        block_record = {
            "mac": target_mac,
            "ips": list(ips),
            "reason": reason,
            "timestamp": datetime.now().isoformat(),
            "action": "BLOCKED",
            "simulated_commands": [
                f"iptables -A INPUT -m mac --mac-source {target_mac} -j DROP",
                f"iptables -A FORWARD -m mac --mac-source {target_mac} -j DROP",
            ] + [f"iptables -A INPUT -s {ip_addr} -j DROP" for ip_addr in ips],
            "device_info": device
        }
        self.block_log.append(block_record)

        # Update score
        if target_mac in self.device_scores:
            self.device_scores[target_mac]["is_blocked"] = True

        return {
            "success": True,
            "message": f"Device {target_mac} has been quarantined",
            "record": block_record
        }

    def unblock_device(self, mac):
        """Unblock a previously blocked device."""
        if mac in self.blocked_devices:
            self.blocked_devices.discard(mac)
            if mac in self.device_scores:
                self.device_scores[mac]["is_blocked"] = False
            self.block_log.append({
                "mac": mac,
                "timestamp": datetime.now().isoformat(),
                "action": "UNBLOCKED"
            })
            return {"success": True, "message": f"Device {mac} has been unblocked"}
        return {"success": False, "message": "Device was not blocked"}

    def get_block_log(self):
        """Get the block/quarantine activity log."""
        return self.block_log

    def get_stats(self):
        """Get summary statistics."""
        self.calculate_scores()
        total_devices = self.fingerprinter.get_device_count()
        all_scores = self.get_all_scores()
        critical_count = sum(1 for s in all_scores if s["risk_level"] == "CRITICAL")
        high_count = sum(1 for s in all_scores if s["risk_level"] == "HIGH")

        return {
            "total_devices": total_devices,
            "active_alerts": len([a for a in self.behavior.get_alerts() if a["status"] == "ACTIVE"]),
            "avg_threat_score": self.get_average_score(),
            "critical_devices": critical_count,
            "high_risk_devices": high_count,
            "blocked_devices": len(self.blocked_devices),
            "total_connections": len(self.attribution.connections),
            "total_sessions": len(self.attribution.active_sessions),
        }
