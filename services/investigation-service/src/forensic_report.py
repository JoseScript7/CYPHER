"""
PROBE — DFIR Forensic Report Generator
Produces structured investigation reports modeled after professional
Digital Forensics & Incident Response (DFIR) reports.
"""

from datetime import datetime
import json


class ForensicReportGenerator:
    """Generates DFIR-structured forensic investigation reports."""

    def __init__(self, fingerprinter, attribution_engine, behavior_analyzer, threat_scorer, reputation_service):
        self.fingerprinter = fingerprinter
        self.attribution = attribution_engine
        self.behavior = behavior_analyzer
        self.threat_scorer = threat_scorer
        self.reputation = reputation_service

    def generate_incident_report(self, target_mac=None):
        """
        Generate a full DFIR incident report.
        If target_mac is given, focus on that device.
        Otherwise, generate report for highest-risk device.
        """
        scores = self.threat_scorer.get_all_scores()
        if not scores and not target_mac:
            return self._empty_report()

        if target_mac:
            target_score = self.threat_scorer.get_score(target_mac)
        else:
            target_score = scores[0]
            target_mac = target_score["mac"]

        device = self.fingerprinter.get_device(target_mac)
        alerts = [a for a in self.behavior.get_alerts() if a.get("src_mac") == target_mac]
        timeline = [e for e in self.behavior.get_timeline() if e.get("src_mac") == target_mac]
        sessions = [s for s in self.attribution.get_sessions() if s.get("src_mac") == target_mac or s.get("dst_mac") == target_mac]

        # Attribution chain
        attribution_chain = None
        if device and device.get("ips"):
            for ip in device["ips"]:
                attr = self.attribution.attribute_internal_ip(ip)
                if attr:
                    attribution_chain = attr
                    break

        # External contacts with reputation
        external_contacts = []
        if attribution_chain:
            for ext_ip in attribution_chain.get("external_contacts", []):
                rep = self.reputation.lookup(ext_ip)
                external_contacts.append(rep)

        # Attack paths involving this device
        attack_paths = []
        for path in self.attribution.get_attack_paths():
            if path["source"]["mac"] == target_mac or path["target"]["mac"] == target_mac:
                attack_paths.append(path)

        # Lateral movement chains
        lateral_chains = self.attribution.get_lateral_movement_chains()
        related_chains = [c for c in lateral_chains if any(n["mac"] == target_mac for n in c)]

        report = {
            "report_id": f"PROBE-IR-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "generated_at": datetime.now().isoformat(),
            "classification": "CONFIDENTIAL — INCIDENT RESPONSE",

            "incident_summary": {
                "title": f"Suspicious Activity Investigation — {device.get('hostname', target_mac) if device else target_mac}",
                "severity": target_score.get("risk_level", "UNKNOWN"),
                "threat_score": target_score.get("score", 0),
                "description": self._generate_summary_text(device, alerts, target_score),
                "recommendation": target_score.get("recommendation", ""),
            },

            "affected_device": {
                "mac_address": target_mac,
                "ip_addresses": device.get("ips", []) if device else [],
                "hostname": device.get("hostname", "Unknown") if device else "Unknown",
                "vendor": device.get("vendor", "Unknown") if device else "Unknown",
                "os": device.get("os_guess", "Unknown") if device else "Unknown",
                "device_type": device.get("device_type", "Unknown") if device else "Unknown",
                "first_seen": device.get("first_seen", "") if device else "",
                "last_seen": device.get("last_seen", "") if device else "",
            },

            "attribution_chain": {
                "public_ip": self.attribution.nat_table.get(target_mac, "—"),
                "gateway_ip": "192.168.1.1",
                "internal_ip": device.get("ips", ["—"])[0] if device and device.get("ips") else "—",
                "mac_address": target_mac,
                "device_fingerprint": {
                    "vendor": device.get("vendor", "Unknown") if device else "Unknown",
                    "os": device.get("os_guess", "Unknown") if device else "Unknown",
                    "hostname": device.get("hostname", "Unknown") if device else "Unknown",
                },
            },

            "attack_timeline": sorted(timeline, key=lambda x: x.get("timestamp", "")),

            "alerts": [{
                "id": a["id"],
                "type": a["type"],
                "severity": a["severity"],
                "timestamp": a["timestamp"],
                "explanation": a["explanation"],
                "details": a["details"]
            } for a in alerts],

            "network_graph": {
                "attack_paths": [{
                    "source_mac": p["source"]["mac"],
                    "source_info": p["source"]["device"],
                    "target_mac": p["target"]["mac"],
                    "target_info": p["target"]["device"]
                } for p in attack_paths],
                "lateral_movement_chains": related_chains,
            },

            "sessions": [{
                "dst_ip": s["dst_ip"],
                "protocol": s["protocol"],
                "duration": s.get("duration_estimate", 0),
                "packets": s["packet_count"],
                "bytes": s["total_bytes"],
                "start": s["start_time"],
                "end": s["last_time"]
            } for s in sessions[:20]],

            "external_contacts": external_contacts[:10],

            "evidence_logs": {
                "total_packets": device.get("packet_count", 0) if device else 0,
                "total_bytes": device.get("total_bytes", 0) if device else 0,
                "protocols_observed": device.get("protocols_used", {}) if device else {},
                "ports_observed": device.get("ports_used", []) if device else [],
            },

            "threat_score_breakdown": {
                "total_score": target_score.get("score", 0),
                "risk_level": target_score.get("risk_level", "UNKNOWN"),
                "factors": target_score.get("factors", []),
            },

            "recommended_actions": self._generate_recommendations(target_score, alerts),

            "is_blocked": target_score.get("is_blocked", False),
        }

        return report

    def generate_network_summary_report(self):
        """Generate a summary report of the entire network."""
        all_devices = self.fingerprinter.get_all_devices()
        all_scores = self.threat_scorer.get_all_scores()
        all_alerts = self.behavior.get_alerts()
        stats = self.threat_scorer.get_stats()

        return {
            "report_id": f"PROBE-NET-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "generated_at": datetime.now().isoformat(),
            "network_overview": {
                "total_devices": stats["total_devices"],
                "total_connections": stats["total_connections"],
                "total_alerts": stats["active_alerts"],
                "avg_threat_score": stats["avg_threat_score"],
                "critical_devices": stats["critical_devices"],
                "high_risk_devices": stats["high_risk_devices"],
                "blocked_devices": stats["blocked_devices"],
            },
            "device_inventory": all_devices,
            "risk_summary": all_scores[:10],
            "recent_alerts": all_alerts[-20:],
            "timeline": self.behavior.get_timeline()[-50:],
        }

    def _generate_summary_text(self, device, alerts, score):
        """Generate human-readable incident summary."""
        if not alerts:
            return "No significant threats detected for this device."

        alert_types = set(a["type"] for a in alerts)
        parts = []

        if "PORT_SCAN" in alert_types:
            parts.append("reconnaissance activity (port scanning)")
        if "BRUTE_FORCE" in alert_types:
            parts.append("credential brute-force attempts")
        if "DATA_EXFILTRATION" in alert_types:
            parts.append("possible data exfiltration")
        if "DNS_TUNNELING" in alert_types:
            parts.append("DNS tunneling")
        if "CONNECTION_FLOOD" in alert_types:
            parts.append("connection flooding (possible DDoS)")
        if "TRAFFIC_ANOMALY" in alert_types:
            parts.append("abnormal traffic patterns")

        hostname = device.get("hostname", "Unknown device") if device else "Unknown device"
        summary = f"Device '{hostname}' has been flagged for: {', '.join(parts)}. "
        summary += f"Threat score: {score.get('score', 0)}/100 ({score.get('risk_level', 'UNKNOWN')}). "
        summary += f"Total alerts: {len(alerts)}."

        return summary

    def _generate_recommendations(self, score, alerts):
        """Generate actionable recommendations."""
        recs = []
        risk = score.get("risk_level", "SAFE")
        alert_types = set(a["type"] for a in alerts)

        if risk in ("CRITICAL", "HIGH"):
            recs.append("IMMEDIATE: Isolate the device from the network")
            recs.append("Conduct a full forensic investigation on the device")

        if "PORT_SCAN" in alert_types:
            recs.append("Review firewall rules to limit port exposure")
        if "BRUTE_FORCE" in alert_types:
            recs.append("Enforce multi-factor authentication on all services")
            recs.append("Implement account lockout policies")
        if "DATA_EXFILTRATION" in alert_types:
            recs.append("Investigate data sensitivity of transferred files")
            recs.append("Review DLP (Data Loss Prevention) policies")
        if "DNS_TUNNELING" in alert_types:
            recs.append("Inspect DNS traffic logs for encoded data")
        if "CONNECTION_FLOOD" in alert_types:
            recs.append("Implement rate limiting on affected services")

        recs.append("Preserve all network logs as forensic evidence")
        recs.append("Report incident per organizational incident response policy")

        return recs

    def _empty_report(self):
        """Return empty report when no data available."""
        return {
            "report_id": f"PROBE-IR-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "generated_at": datetime.now().isoformat(),
            "incident_summary": {
                "title": "No Incidents Detected",
                "severity": "SAFE",
                "threat_score": 0,
                "description": "No suspicious activity has been detected on the network.",
                "recommendation": "Continue monitoring."
            },
            "affected_device": None,
            "alerts": [],
            "attack_timeline": [],
            "recommended_actions": ["Continue normal monitoring"]
        }
