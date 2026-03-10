"""
PROBE — Network Sensor (Layer 1)
Captures network packets via Scapy or generates simulated traffic.
Supports both LIVE mode (real packet capture) and SIMULATE mode (demo data).
"""

import time
import threading
import json
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, ARP, IP, TCP, UDP, DNS, ICMP, Ether, DHCP, Raw, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[SENSOR] WARNING: Scapy not available. Live capture disabled.")


class NetworkSensor:
    """Layer 1 — Packet capture and raw data extraction."""

    def __init__(self, mode="simulate", interface=None):
        self.mode = mode
        self.interface = interface
        self.running = False
        self.packet_buffer = []
        self.packet_lock = threading.Lock()
        self.callbacks = []
        self._capture_thread = None
        self.stats = {
            "packets_captured": 0,
            "bytes_captured": 0,
            "start_time": None,
            "protocols": defaultdict(int)
        }

    def register_callback(self, callback):
        """Register a function to be called for each captured packet."""
        self.callbacks.append(callback)

    def start(self):
        """Start packet capture in background thread."""
        self.running = True
        self.stats["start_time"] = datetime.now().isoformat()
        if self.mode == "live" and SCAPY_AVAILABLE:
            self._capture_thread = threading.Thread(target=self._live_capture, daemon=True)
            self._capture_thread.start()
            print(f"[SENSOR] Live capture started on interface: {self.interface or 'default'}")
        else:
            print("[SENSOR] Running in simulation mode")

    def stop(self):
        """Stop packet capture."""
        self.running = False
        if self._capture_thread:
            self._capture_thread.join(timeout=2)
        print("[SENSOR] Capture stopped")

    def _live_capture(self):
        """Capture real packets using Scapy."""
        try:
            sniff(
                iface=self.interface,
                prn=self._process_live_packet,
                store=False,
                stop_filter=lambda _: not self.running
            )
        except Exception as e:
            print(f"[SENSOR] Capture error: {e}")
            print("[SENSOR] Try running with administrator privileges for live capture.")

    def _process_live_packet(self, pkt):
        """Extract data from a real Scapy packet."""
        packet_data = {
            "timestamp": datetime.now().isoformat(),
            "src_mac": None,
            "dst_mac": None,
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "protocol": "OTHER",
            "ttl": None,
            "size": len(pkt),
            "flags": None,
            "payload_size": 0,
            "raw_info": {}
        }

        # Ethernet layer
        if pkt.haslayer(Ether):
            packet_data["src_mac"] = pkt[Ether].src.upper()
            packet_data["dst_mac"] = pkt[Ether].dst.upper()

        # ARP layer
        if pkt.haslayer(ARP):
            packet_data["protocol"] = "ARP"
            packet_data["src_ip"] = pkt[ARP].psrc
            packet_data["dst_ip"] = pkt[ARP].pdst
            packet_data["src_mac"] = pkt[ARP].hwsrc.upper()
            packet_data["raw_info"]["arp_op"] = pkt[ARP].op

        # IP layer
        if pkt.haslayer(IP):
            packet_data["src_ip"] = pkt[IP].src
            packet_data["dst_ip"] = pkt[IP].dst
            packet_data["ttl"] = pkt[IP].ttl

        # TCP layer
        if pkt.haslayer(TCP):
            packet_data["protocol"] = "TCP"
            packet_data["src_port"] = pkt[TCP].sport
            packet_data["dst_port"] = pkt[TCP].dport
            packet_data["flags"] = str(pkt[TCP].flags)
            if pkt[TCP].dport == 22 or pkt[TCP].sport == 22:
                packet_data["protocol"] = "SSH"
            elif pkt[TCP].dport == 80 or pkt[TCP].sport == 80:
                packet_data["protocol"] = "HTTP"
            elif pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                packet_data["protocol"] = "HTTPS"
            elif pkt[TCP].dport == 3389 or pkt[TCP].sport == 3389:
                packet_data["protocol"] = "RDP"

        # UDP layer
        if pkt.haslayer(UDP):
            packet_data["protocol"] = "UDP"
            packet_data["src_port"] = pkt[UDP].sport
            packet_data["dst_port"] = pkt[UDP].dport
            if pkt.haslayer(DNS):
                packet_data["protocol"] = "DNS"
                if pkt[DNS].qd:
                    try:
                        packet_data["raw_info"]["dns_query"] = pkt[DNS].qd.qname.decode()
                    except:
                        pass

        # ICMP layer
        if pkt.haslayer(ICMP):
            packet_data["protocol"] = "ICMP"

        # DHCP layer
        if pkt.haslayer(DHCP):
            packet_data["protocol"] = "DHCP"
            try:
                options = {opt[0]: opt[1] for opt in pkt[DHCP].options if isinstance(opt, tuple)}
                packet_data["raw_info"]["dhcp_options"] = {k: str(v) for k, v in options.items()}
            except:
                pass

        # Payload size
        if pkt.haslayer(Raw):
            packet_data["payload_size"] = len(pkt[Raw].load)

        self._dispatch_packet(packet_data)

    def inject_packet(self, packet_data):
        """Inject a simulated packet into the processing pipeline."""
        if "timestamp" not in packet_data:
            packet_data["timestamp"] = datetime.now().isoformat()
        self._dispatch_packet(packet_data)

    def _dispatch_packet(self, packet_data):
        """Send packet data to all registered callbacks and buffer."""
        self.stats["packets_captured"] += 1
        self.stats["bytes_captured"] += packet_data.get("size", 0)
        self.stats["protocols"][packet_data.get("protocol", "OTHER")] += 1

        with self.packet_lock:
            self.packet_buffer.append(packet_data)
            # Keep buffer manageable
            if len(self.packet_buffer) > 10000:
                self.packet_buffer = self.packet_buffer[-5000:]

        for callback in self.callbacks:
            try:
                callback(packet_data)
            except Exception as e:
                print(f"[SENSOR] Callback error: {e}")

    def get_recent_packets(self, count=100):
        """Get the most recent packets from the buffer."""
        with self.packet_lock:
            return list(self.packet_buffer[-count:])

    def get_stats(self):
        """Get sensor statistics."""
        return {
            "packets_captured": self.stats["packets_captured"],
            "bytes_captured": self.stats["bytes_captured"],
            "start_time": self.stats["start_time"],
            "protocols": dict(self.stats["protocols"]),
            "mode": self.mode,
            "running": self.running
        }
