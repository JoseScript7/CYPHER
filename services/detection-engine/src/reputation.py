"""
PROBE — IP Reputation & Geolocation Service
Provides threat intelligence correlation using local database
and external APIs (ip-api.com). Identifies known botnet IPs,
C2 servers, TOR exit nodes, and malware distributors.
"""

import json
import os
import requests
from datetime import datetime
from functools import lru_cache


class ReputationService:
    """IP geolocation + threat intelligence correlation."""

    def __init__(self):
        self.threat_db = self._load_threat_db()
        self._geo_cache = {}
        self._api_enabled = True

    def _load_threat_db(self):
        """Load local threat intelligence database."""
        db_path = os.path.join(os.path.dirname(__file__), "threat_intel.json")
        try:
            with open(db_path, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            print("[REPUTATION] WARNING: threat_intel.json not found")
            return {"known_bad_ips": {}, "suspicious_ports": [], "c2_domains": []}

    def lookup(self, ip):
        """Full reputation lookup for an IP address."""
        result = {
            "ip": ip,
            "is_private": self._is_private_ip(ip),
            "geo": None,
            "threat": None,
            "reputation_score": 100,  # 100 = safe, 0 = malicious
            "flags": [],
            "timestamp": datetime.now().isoformat()
        }

        # Skip private IPs
        if result["is_private"]:
            result["geo"] = {"country": "Local", "city": "Internal Network", "isp": "Private"}
            return result

        # Check local threat database
        threat_info = self.threat_db.get("known_bad_ips", {}).get(ip)
        if threat_info:
            result["threat"] = threat_info
            result["reputation_score"] = 10
            result["flags"].append(f"KNOWN THREAT: {threat_info.get('label', 'Malicious IP')}")
            threat_type = threat_info.get("type", "unknown")
            if threat_type == "c2":
                result["flags"].append("⚠ COMMAND & CONTROL SERVER")
                result["reputation_score"] = 0
            elif threat_type == "tor":
                result["flags"].append("🧅 TOR EXIT NODE")
                result["reputation_score"] = 15
            elif threat_type == "botnet":
                result["flags"].append("🤖 BOTNET INFRASTRUCTURE")
                result["reputation_score"] = 5
            elif threat_type == "malware":
                result["flags"].append("☠ MALWARE DISTRIBUTION")
                result["reputation_score"] = 0
            elif threat_type == "bruteforce":
                result["flags"].append("🔓 KNOWN BRUTE FORCE SOURCE")
                result["reputation_score"] = 10
            elif threat_type == "scanner":
                result["flags"].append("🔍 KNOWN SCANNER")
                result["reputation_score"] = 25

        # Geolocation lookup
        geo = self._get_geo(ip)
        if geo:
            result["geo"] = geo

        return result

    def _get_geo(self, ip):
        """Get geolocation for an IP using ip-api.com."""
        if ip in self._geo_cache:
            return self._geo_cache[ip]

        if not self._api_enabled:
            return self._fallback_geo(ip)

        try:
            resp = requests.get(
                f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,city,isp,org,as",
                timeout=3
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    geo = {
                        "country": data.get("country", "Unknown"),
                        "country_code": data.get("countryCode", "??"),
                        "region": data.get("region", ""),
                        "city": data.get("city", "Unknown"),
                        "isp": data.get("isp", "Unknown"),
                        "org": data.get("org", ""),
                        "as": data.get("as", "")
                    }
                    self._geo_cache[ip] = geo
                    return geo
        except requests.RequestException:
            self._api_enabled = False
            print("[REPUTATION] API unavailable, using fallback geo data")

        return self._fallback_geo(ip)

    def _fallback_geo(self, ip):
        """Fallback geolocation based on IP range heuristics."""
        parts = ip.split(".")
        if len(parts) != 4:
            return {"country": "Unknown", "city": "Unknown", "isp": "Unknown"}

        first = int(parts[0])
        # Very rough heuristics for demo
        if first in range(1, 50):
            return {"country": "United States", "country_code": "US", "city": "Unknown", "isp": "US ISP"}
        elif first in range(77, 100):
            return {"country": "Europe", "country_code": "EU", "city": "Unknown", "isp": "EU ISP"}
        elif first in range(100, 120):
            return {"country": "Asia", "country_code": "AS", "city": "Unknown", "isp": "Asian ISP"}
        elif first in range(170, 200):
            return {"country": "South America", "country_code": "SA", "city": "Unknown", "isp": "SA ISP"}
        else:
            return {"country": "Unknown", "country_code": "??", "city": "Unknown", "isp": "Unknown ISP"}

    def check_port_reputation(self, port):
        """Check if a port is suspicious."""
        suspicious = self.threat_db.get("suspicious_ports", [])
        return port in suspicious

    def is_known_bad(self, ip):
        """Quick check if IP is in known-bad list."""
        return ip in self.threat_db.get("known_bad_ips", {})

    def _is_private_ip(self, ip):
        """Check if IP is private."""
        if not ip:
            return True
        parts = ip.split(".")
        if len(parts) != 4:
            return True
        try:
            first, second = int(parts[0]), int(parts[1])
            return (first == 10 or (first == 172 and 16 <= second <= 31) or
                    (first == 192 and second == 168) or first == 127)
        except:
            return True
