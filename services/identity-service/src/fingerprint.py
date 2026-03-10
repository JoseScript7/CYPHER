"""
PROBE — Device Fingerprinting (Layer 2)
Identifies devices by MAC vendor, TTL-based OS detection,
protocol fingerprinting, and hostname extraction.
"""

import json
import os
from datetime import datetime
from collections import defaultdict


class DeviceFingerprinter:
    """Layer 2 — Build and maintain device identity profiles."""

    def __init__(self):
        self.devices = {}  # keyed by MAC address
        self.oui_db = self._load_oui_db()

    def reset(self):
        """Clear all device data for a clean start."""
        self.devices = {}
        print("[FINGERPRINT] All device data cleared")

    def _load_oui_db(self):
        """Load MAC OUI vendor database."""
        oui_path = os.path.join(os.path.dirname(__file__), "oui.json")
        try:
            with open(oui_path, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            print("[FINGERPRINT] WARNING: oui.json not found")
            return {}

    def process_packet(self, packet_data):
        """Process a packet to update device fingerprints."""
        src_mac = packet_data.get("src_mac")
        if not src_mac or src_mac == "FF:FF:FF:FF:FF:FF":
            return

        if src_mac not in self.devices:
            self.devices[src_mac] = {
                "mac": src_mac,
                "vendor": self._lookup_vendor(src_mac),
                "ips": set(),
                "os_guess": "Unknown",
                "ttl_values": [],
                "hostname": None,
                "first_seen": packet_data["timestamp"],
                "last_seen": packet_data["timestamp"],
                "protocols_used": defaultdict(int),
                "ports_used": set(),
                "destinations": set(),
                "total_bytes": 0,
                "packet_count": 0,
                "typical_ports": set(),
                "typical_destinations": set(),
                "hourly_activity": defaultdict(int),
                "device_type": "Unknown",
                "sessions": [],
                "risk_factors": [],
            }

        device = self.devices[src_mac]
        device["last_seen"] = packet_data["timestamp"]
        device["packet_count"] += 1
        device["total_bytes"] += packet_data.get("size", 0)

        # Track IP addresses
        src_ip = packet_data.get("src_ip")
        if src_ip:
            device["ips"].add(src_ip)

        # Track protocol usage
        protocol = packet_data.get("protocol", "OTHER")
        device["protocols_used"][protocol] += 1

        # Track ports
        src_port = packet_data.get("src_port")
        dst_port = packet_data.get("dst_port")
        if dst_port:
            device["ports_used"].add(dst_port)
        if src_port:
            device["ports_used"].add(src_port)

        # Track destinations
        dst_ip = packet_data.get("dst_ip")
        if dst_ip:
            device["destinations"].add(dst_ip)

        # TTL-based OS detection
        ttl = packet_data.get("ttl")
        if ttl:
            device["ttl_values"].append(ttl)
            device["os_guess"] = self._guess_os(ttl)

        # Hostname extraction from DHCP/mDNS
        raw_info = packet_data.get("raw_info", {})
        if "dhcp_options" in raw_info:
            dhcp_opts = raw_info["dhcp_options"]
            if "hostname" in dhcp_opts:
                device["hostname"] = dhcp_opts["hostname"]

        # Track hourly activity for profiling
        try:
            hour = datetime.fromisoformat(packet_data["timestamp"]).hour
            device["hourly_activity"][hour] += 1
        except:
            pass

        # Device type classification
        device["device_type"] = self._classify_device(device)

    def _lookup_vendor(self, mac):
        """Lookup MAC vendor from OUI database."""
        prefix = mac[:8].upper()
        vendor = self.oui_db.get(prefix)
        if vendor:
            return vendor
        # Try with colons
        prefix_colon = mac.replace("-", ":").upper()[:8]
        return self.oui_db.get(prefix_colon, "Unknown Vendor")

    def _guess_os(self, ttl):
        """Guess OS based on TTL value."""
        if ttl <= 64:
            if ttl > 48:
                return "Linux/Unix/macOS"
            else:
                return "Linux (distant)"
        elif ttl <= 128:
            if ttl > 112:
                return "Windows"
            else:
                return "Windows (distant)"
        elif ttl <= 255:
            return "Cisco/Network Device"
        return "Unknown"

    def _classify_device(self, device):
        """Classify device type based on behavior patterns."""
        vendor = device.get("vendor", "").lower()
        protocols = device.get("protocols_used", {})
        ports = device.get("ports_used", set())

        if any(v in vendor for v in ["apple", "samsung", "xiaomi", "motorola", "huawei"]):
            if "DHCP" in protocols or 5353 in ports:
                return "Smartphone"
            return "Mobile Device"
        elif any(v in vendor for v in ["cisco", "tp-link", "d-link", "netgear", "asus"]):
            return "Router/Switch"
        elif any(v in vendor for v in ["raspberry"]):
            return "IoT Device"
        elif any(v in vendor for v in ["vmware", "virtualbox", "hyper-v"]):
            return "Virtual Machine"
        elif any(v in vendor for v in ["intel", "hp", "dell", "microsoft"]):
            os_guess = device.get("os_guess", "")
            if "Windows" in os_guess:
                return "Windows Laptop/Desktop"
            elif "Linux" in os_guess:
                return "Linux Workstation"
            return "Computer"
        elif "test" in vendor.lower() or "simulation" in vendor.lower():
            return "Simulated Device"

        # Behavior-based classification
        if 80 in ports or 443 in ports or 8080 in ports:
            if device.get("packet_count", 0) > 1000:
                return "Server"
        if 22 in ports and device.get("packet_count", 0) > 500:
            return "Server"

        return "Unknown Device"

    def get_device(self, mac):
        """Get a single device's fingerprint."""
        device = self.devices.get(mac)
        if device:
            return self._serialize_device(device)
        return None

    def get_all_devices(self):
        """Get all discovered devices."""
        return [self._serialize_device(d) for d in self.devices.values()]

    def _serialize_device(self, device):
        """Convert device data to JSON-serializable format."""
        return {
            "mac": device["mac"],
            "vendor": device["vendor"],
            "ips": list(device["ips"]),
            "os_guess": device["os_guess"],
            "hostname": device["hostname"],
            "first_seen": device["first_seen"],
            "last_seen": device["last_seen"],
            "protocols_used": dict(device["protocols_used"]),
            "ports_used": sorted(list(device["ports_used"]))[:50],
            "destinations": list(device["destinations"])[:50],
            "total_bytes": device["total_bytes"],
            "packet_count": device["packet_count"],
            "device_type": device["device_type"],
            "typical_ports": sorted(list(device.get("typical_ports", set())))[:20],
            "typical_destinations": list(device.get("typical_destinations", set()))[:20],
            "hourly_activity": dict(device.get("hourly_activity", {})),
            "risk_factors": device.get("risk_factors", []),
        }

    def get_device_count(self):
        """Get total number of discovered devices."""
        return len(self.devices)

    def build_profiles(self):
        """Build behavioral profiles for all devices (baseline learning)."""
        for mac, device in self.devices.items():
            # Set typical ports (most used)
            device["typical_ports"] = set(sorted(device["ports_used"])[:10])
            # Set typical destinations (most seen)
            device["typical_destinations"] = set(list(device["destinations"])[:10])
