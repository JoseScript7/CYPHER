"""
PROBE — Attribution Engine (Layer 3)
The X-Factor: Maps Public IP → Internal IP → MAC → Device → User Session.
Correlates NAT translations, ARP tables, and session history to attribute
network activity to specific internal devices even behind shared public IPs.
"""

from datetime import datetime
from collections import defaultdict


class AttributionEngine:
    """Layer 3 — NAT de-anonymization and device attribution."""

    def __init__(self, fingerprinter):
        self.fingerprinter = fingerprinter
        # Maps: public_ip -> list of (internal_ip, mac, timestamp)
        self.nat_table = defaultdict(list)
        # Maps: internal_ip -> mac
        self.arp_table = {}
        # Maps: mac -> list of session records
        self.session_history = defaultdict(list)
        # Maps: connection tuple -> session data
        self.active_sessions = {}
        # Attack path graph: src_mac -> set of dst_macs (lateral movement)
        self.connection_graph = defaultdict(set)
        # All connections for visualization
        self.connections = []

    def reset(self):
        """Clear all attribution data for a clean start."""
        self.nat_table = defaultdict(list)
        self.arp_table = {}
        self.session_history = defaultdict(list)
        self.active_sessions = {}
        self.connection_graph = defaultdict(set)
        self.connections = []
        print("[ATTRIBUTION] All attribution data cleared")

    def process_packet(self, packet_data):
        """Process packet for attribution mapping."""
        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        src_mac = packet_data.get("src_mac")
        dst_mac = packet_data.get("dst_mac")
        protocol = packet_data.get("protocol", "OTHER")
        timestamp = packet_data.get("timestamp", datetime.now().isoformat())

        if not src_ip or not src_mac:
            return

        # Update ARP table (IP → MAC mapping)
        if src_mac != "FF:FF:FF:FF:FF:FF":
            self.arp_table[src_ip] = src_mac

        # Detect NAT: if src_ip is private but dst_ip is public
        if self._is_private_ip(src_ip) and dst_ip and not self._is_private_ip(dst_ip):
            self.nat_table[dst_ip].append({
                "internal_ip": src_ip,
                "mac": src_mac,
                "timestamp": timestamp,
                "protocol": protocol
            })

        # Track connections
        if dst_ip:
            conn_key = f"{src_ip}:{dst_ip}:{protocol}"
            if conn_key not in self.active_sessions:
                self.active_sessions[conn_key] = {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_mac": src_mac,
                    "dst_mac": dst_mac,
                    "protocol": protocol,
                    "start_time": timestamp,
                    "last_time": timestamp,
                    "packet_count": 0,
                    "total_bytes": 0,
                    "src_port": packet_data.get("src_port"),
                    "dst_port": packet_data.get("dst_port"),
                }
            session = self.active_sessions[conn_key]
            session["last_time"] = timestamp
            session["packet_count"] += 1
            session["total_bytes"] += packet_data.get("size", 0)

            # Build connection graph for lateral movement tracking
            if src_mac and dst_mac and src_mac != dst_mac:
                self.connection_graph[src_mac].add(dst_mac)

            # Store connection record
            conn_record = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "protocol": protocol,
                "src_port": packet_data.get("src_port"),
                "dst_port": packet_data.get("dst_port"),
                "timestamp": timestamp,
                "size": packet_data.get("size", 0)
            }
            self.connections.append(conn_record)
            # Keep connections manageable
            if len(self.connections) > 20000:
                self.connections = self.connections[-10000:]

    def attribute_external_ip(self, external_ip):
        """
        Given an external IP, determine which internal device(s) communicated with it.
        This is the core NAT attribution feature.
        """
        if external_ip in self.nat_table:
            entries = self.nat_table[external_ip]
            attributed = {}
            for entry in entries:
                mac = entry["mac"]
                if mac not in attributed:
                    device = self.fingerprinter.get_device(mac)
                    attributed[mac] = {
                        "internal_ip": entry["internal_ip"],
                        "mac": mac,
                        "device_info": device,
                        "first_contact": entry["timestamp"],
                        "last_contact": entry["timestamp"],
                        "protocol": entry["protocol"],
                        "contact_count": 0
                    }
                attributed[mac]["last_contact"] = entry["timestamp"]
                attributed[mac]["contact_count"] += 1
            return list(attributed.values())
        return []

    def attribute_internal_ip(self, internal_ip):
        """Given an internal IP, return the device attribution chain."""
        mac = self.arp_table.get(internal_ip)
        if mac:
            device = self.fingerprinter.get_device(mac)
            return {
                "internal_ip": internal_ip,
                "mac": mac,
                "device_info": device,
                "sessions": self._get_device_sessions(mac),
                "external_contacts": self._get_external_contacts(mac)
            }
        return None

    def get_attack_paths(self):
        """
        Reconstruct attack paths using the connection graph.
        Returns paths showing lateral movement between devices.
        """
        paths = []
        for src_mac, dst_macs in self.connection_graph.items():
            src_device = self.fingerprinter.get_device(src_mac)
            for dst_mac in dst_macs:
                dst_device = self.fingerprinter.get_device(dst_mac)
                paths.append({
                    "source": {
                        "mac": src_mac,
                        "device": src_device
                    },
                    "target": {
                        "mac": dst_mac,
                        "device": dst_device
                    }
                })
        return paths

    def get_lateral_movement_chains(self):
        """Detect multi-hop lateral movement (A→B→C)."""
        chains = []
        visited = set()

        def dfs(mac, current_chain):
            if mac in visited:
                return
            visited.add(mac)
            current_chain.append(mac)
            if mac in self.connection_graph:
                for next_mac in self.connection_graph[mac]:
                    if next_mac not in visited:
                        dfs(next_mac, current_chain)
            if len(current_chain) >= 3:
                chain_detail = []
                for m in current_chain:
                    device = self.fingerprinter.get_device(m)
                    chain_detail.append({
                        "mac": m,
                        "device": device
                    })
                chains.append(chain_detail)
            visited.remove(mac)
            current_chain.pop()

        for mac in self.connection_graph:
            dfs(mac, [])

        return chains

    def get_all_connections(self, limit=500):
        """Get all connection records."""
        return self.connections[-limit:]

    def get_sessions(self):
        """Get all active sessions (reconstructed)."""
        sessions = []
        for key, session in self.active_sessions.items():
            sessions.append({
                "id": key,
                "src_ip": session["src_ip"],
                "dst_ip": session["dst_ip"],
                "src_mac": session["src_mac"],
                "dst_mac": session["dst_mac"],
                "protocol": session["protocol"],
                "src_port": session["src_port"],
                "dst_port": session["dst_port"],
                "start_time": session["start_time"],
                "last_time": session["last_time"],
                "packet_count": session["packet_count"],
                "total_bytes": session["total_bytes"],
                "duration_estimate": self._calc_duration(session["start_time"], session["last_time"])
            })
        return sessions

    def _get_device_sessions(self, mac):
        """Get all sessions for a specific device."""
        sessions = []
        for key, session in self.active_sessions.items():
            if session["src_mac"] == mac or session["dst_mac"] == mac:
                sessions.append(session)
        return sessions[-20:]

    def _get_external_contacts(self, mac):
        """Get all external IPs a device has contacted."""
        contacts = set()
        for conn in self.connections:
            if conn["src_mac"] == mac and not self._is_private_ip(conn.get("dst_ip", "")):
                contacts.add(conn["dst_ip"])
        return list(contacts)

    def _is_private_ip(self, ip):
        """Check if an IP address is private (RFC 1918)."""
        if not ip:
            return False
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            first = int(parts[0])
            second = int(parts[1])
            if first == 10:
                return True
            if first == 172 and 16 <= second <= 31:
                return True
            if first == 192 and second == 168:
                return True
            if first == 127:
                return True
        except ValueError:
            pass
        return False

    def _calc_duration(self, start, end):
        """Calculate duration between two ISO timestamps."""
        try:
            s = datetime.fromisoformat(start)
            e = datetime.fromisoformat(end)
            delta = (e - s).total_seconds()
            return max(0, delta)
        except:
            return 0
