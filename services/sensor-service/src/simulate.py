"""
PROBE — Simulation Engine v2
Generates aggressive, fast, realistic network traffic for hackathon demo.
Scenarios: Normal traffic, Port scan, Brute force, Data exfiltration,
NAT-masked attack, Lateral movement, DNS tunneling, C2 beaconing.
Runs as background threads feeding packets into the sensor pipeline.
"""

import time
import random
import threading
from datetime import datetime, timedelta


class TrafficSimulator:
    """Generates realistic simulated network traffic for demo purposes."""

    def __init__(self, sensor):
        self.sensor = sensor
        self.running = False
        self._thread = None
        self._scenario_thread = None
        self._beacon_thread = None

        # Simulated network topology
        self.gateway = {
            "ip": "192.168.1.1",
            "mac": "D8:07:B6:AA:11:22",
            "public_ip": "203.0.113.5"
        }

        self.devices = [
            {"ip": "192.168.1.10", "mac": "3C:22:FB:11:22:33", "name": "Anna-MacBook", "type": "laptop", "os": "macOS", "vendor": "Apple"},
            {"ip": "192.168.1.12", "mac": "9C:4E:36:44:55:66", "name": "DESKTOP-WORK01", "type": "desktop", "os": "Windows", "vendor": "Intel"},
            {"ip": "192.168.1.15", "mac": "E8:6D:CB:77:88:99", "name": "Galaxy-S23", "type": "phone", "os": "Android", "vendor": "Samsung"},
            {"ip": "192.168.1.20", "mac": "B8:27:EB:AA:BB:CC", "name": "IoT-Camera-01", "type": "iot", "os": "Linux", "vendor": "Raspberry Pi"},
            {"ip": "192.168.1.25", "mac": "00:0C:29:DD:EE:FF", "name": "Ubuntu-Server", "type": "server", "os": "Linux", "vendor": "VMware"},
            {"ip": "192.168.1.30", "mac": "AC:BC:32:11:AA:BB", "name": "WiFi-Printer", "type": "iot", "os": "Embedded", "vendor": "HP"},
        ]

        # Attacker device
        self.attacker = {
            "ip": "192.168.1.45",
            "mac": "DE:AD:BE:EF:CA:FE",
            "name": "KALI-ATTACKER",
            "type": "laptop",
            "os": "Linux",
            "vendor": "Unknown"
        }

        # External IPs for traffic simulation
        self.external_ips = [
            "142.250.190.46",   # Google
            "151.101.1.69",     # Reddit
            "140.82.121.3",     # GitHub
            "104.244.42.193",   # Twitter
            "157.240.1.35",     # Facebook
            "52.84.150.35",     # AWS
            "13.107.42.14",     # Microsoft
            "172.217.14.110",   # Google 2
            "151.101.129.140",  # Stack Overflow
            "104.18.32.68",     # Cloudflare
        ]

        # Known bad external IPs
        self.bad_external_ips = [
            "45.33.32.156",    # Known scanner
            "185.220.101.35",  # TOR exit
            "198.98.56.149",   # C2
            "91.219.236.174",  # Malware
            "5.188.62.214",    # Brute force
        ]

        # C2 beaconing target
        self.c2_beacon_ip = "198.98.56.149"

    def stop(self):
        """Stop all simulation traffic."""
        self.running = False
        print("[SIMULATOR] Simulation stopped")

    def start_background_traffic(self):
        """Start generating normal background traffic."""
        self.running = True
        self._thread = threading.Thread(target=self._generate_background, daemon=True)
        self._thread.start()
        print("[SIMULATOR] Background traffic started")

    def start_attack_scenario(self, scenario="full_demo"):
        """Start an attack scenario."""
        self._scenario_thread = threading.Thread(
            target=self._run_scenario,
            args=(scenario,),
            daemon=True
        )
        self._scenario_thread.start()
        print(f"[SIMULATOR] Attack scenario '{scenario}' started")

    def stop(self):
        """Stop all simulation."""
        self.running = False
        if self._thread:
            self._thread.join(timeout=2)
        if self._scenario_thread:
            self._scenario_thread.join(timeout=2)
        if self._beacon_thread:
            self._beacon_thread.join(timeout=2)
        print("[SIMULATOR] Simulation stopped")

    def _generate_background(self):
        """Generate normal-looking background traffic — FAST."""
        # Phase 1: Device discovery
        self._device_discovery()
        time.sleep(0.5)

        # Phase 2: Continuous normal traffic at high rate
        while self.running:
            device = random.choice(self.devices)
            traffic_type = random.choices(
                ["web", "dns", "arp", "https", "icmp", "smb", "mdns"],
                weights=[25, 22, 8, 28, 5, 7, 5],
                k=1
            )[0]

            if traffic_type == "web":
                self._generate_http_traffic(device)
            elif traffic_type == "dns":
                self._generate_dns_traffic(device)
            elif traffic_type == "arp":
                self._generate_arp_traffic(device)
            elif traffic_type == "https":
                self._generate_https_traffic(device)
            elif traffic_type == "icmp":
                self._generate_icmp_traffic(device)
            elif traffic_type == "smb":
                self._generate_smb_traffic(device)
            elif traffic_type == "mdns":
                self._generate_mdns_traffic(device)

            # FAST packet rate — 5-15 packets per second
            time.sleep(random.uniform(0.06, 0.18))

    def _device_discovery(self):
        """Simulate initial device discovery via ARP and DHCP."""
        for device in self.devices:
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": device["mac"],
                "dst_mac": "FF:FF:FF:FF:FF:FF",
                "src_ip": device["ip"],
                "dst_ip": "255.255.255.255",
                "protocol": "ARP",
                "size": 42,
                "ttl": self._get_ttl(device["os"]),
                "raw_info": {"arp_op": 1}
            })
            time.sleep(0.03)

            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": device["mac"],
                "dst_mac": "FF:FF:FF:FF:FF:FF",
                "src_ip": "0.0.0.0",
                "dst_ip": "255.255.255.255",
                "protocol": "DHCP",
                "src_port": 68,
                "dst_port": 67,
                "size": 300,
                "ttl": self._get_ttl(device["os"]),
                "raw_info": {
                    "dhcp_options": {"hostname": device["name"], "message-type": "discover"}
                }
            })
            time.sleep(0.03)

        # Gateway ARP
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": self.gateway["mac"],
            "dst_mac": "FF:FF:FF:FF:FF:FF",
            "src_ip": self.gateway["ip"],
            "dst_ip": "255.255.255.255",
            "protocol": "ARP",
            "size": 42,
            "ttl": 255,
            "raw_info": {"arp_op": 2}
        })

    def _generate_http_traffic(self, device):
        dst = random.choice(self.external_ips)
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": self.gateway["mac"],
            "src_ip": device["ip"],
            "dst_ip": dst,
            "src_port": random.randint(49152, 65535),
            "dst_port": 80,
            "protocol": "HTTP",
            "size": random.randint(64, 1500),
            "ttl": self._get_ttl(device["os"]),
            "flags": "PA",
            "payload_size": random.randint(0, 1200),
            "raw_info": {}
        })

    def _generate_https_traffic(self, device):
        dst = random.choice(self.external_ips)
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": self.gateway["mac"],
            "src_ip": device["ip"],
            "dst_ip": dst,
            "src_port": random.randint(49152, 65535),
            "dst_port": 443,
            "protocol": "HTTPS",
            "size": random.randint(64, 1500),
            "ttl": self._get_ttl(device["os"]),
            "flags": "PA",
            "payload_size": random.randint(0, 1200),
            "raw_info": {}
        })

    def _generate_dns_traffic(self, device):
        domains = [
            "google.com.", "github.com.", "reddit.com.", "cdn.example.com.",
            "api.microsoft.com.", "fonts.googleapis.com.", "static.cloudflare.com.",
            "slack.com.", "npm.pkg.github.com.", "pypi.org.", "aws.amazon.com.",
            "zoom.us.", "teams.microsoft.com.", "docs.google.com.",
        ]
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": self.gateway["mac"],
            "src_ip": device["ip"],
            "dst_ip": "8.8.8.8",
            "src_port": random.randint(49152, 65535),
            "dst_port": 53,
            "protocol": "DNS",
            "size": random.randint(40, 75),
            "ttl": self._get_ttl(device["os"]),
            "raw_info": {"dns_query": random.choice(domains)}
        })

    def _generate_arp_traffic(self, device):
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": "FF:FF:FF:FF:FF:FF",
            "src_ip": device["ip"],
            "dst_ip": self.gateway["ip"],
            "protocol": "ARP",
            "size": 42,
            "ttl": None,
            "raw_info": {"arp_op": 1}
        })

    def _generate_icmp_traffic(self, device):
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": self.gateway["mac"],
            "src_ip": device["ip"],
            "dst_ip": self.gateway["ip"],
            "protocol": "ICMP",
            "size": 84,
            "ttl": self._get_ttl(device["os"]),
            "raw_info": {}
        })

    def _generate_smb_traffic(self, device):
        """Internal SMB/file sharing traffic."""
        target = random.choice(self.devices)
        if target["ip"] == device["ip"]:
            return
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": target["mac"],
            "src_ip": device["ip"],
            "dst_ip": target["ip"],
            "src_port": random.randint(49152, 65535),
            "dst_port": 445,
            "protocol": "SMB",
            "size": random.randint(200, 1400),
            "ttl": self._get_ttl(device["os"]),
            "flags": "PA",
            "payload_size": random.randint(100, 1200),
            "raw_info": {}
        })

    def _generate_mdns_traffic(self, device):
        """mDNS announcement for device discovery."""
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": device["mac"],
            "dst_mac": "01:00:5E:00:00:FB",
            "src_ip": device["ip"],
            "dst_ip": "224.0.0.251",
            "src_port": 5353,
            "dst_port": 5353,
            "protocol": "DNS",
            "size": random.randint(60, 200),
            "ttl": 255,
            "raw_info": {"dns_query": f"{device['name']}.local."}
        })

    # ======================== Scenarios ========================

    def _run_scenario(self, scenario):
        """Run attack scenarios with faster timing."""
        time.sleep(2)  # Short warm-up

        if scenario == "full_demo":
            self._scenario_full_demo()
        elif scenario == "port_scan":
            self._scenario_port_scan()
        elif scenario == "brute_force":
            self._scenario_brute_force()
        elif scenario == "lateral_movement":
            self._scenario_lateral_movement()
        elif scenario == "data_exfiltration":
            self._scenario_data_exfiltration()
        elif scenario == "dns_tunneling":
            self._scenario_dns_tunneling()
        elif scenario == "c2_beaconing":
            self._start_c2_beacon()

    def _scenario_full_demo(self):
        """
        Full hackathon demo scenario — AGGRESSIVE AND FAST:
        1. Attacker joins
        2. Port scan (fast)
        3. SSH brute force
        4. DNS tunneling
        5. Lateral movement
        6. Data exfiltration to C2
        7. C2 beaconing (continuous)
        """
        print("[SIMULATOR] === FULL DEMO — ATTACK SIMULATION STARTING ===")

        # Step 1: Attacker joins (1 second)
        print("[SIMULATOR] [1/7] Attacker joining network...")
        self._attacker_join()
        time.sleep(1)

        # Step 2: Reconnaissance — Port scan (fast, ~2 seconds)
        print("[SIMULATOR] [2/7] Port scan...")
        self._scenario_port_scan()
        time.sleep(2)

        # Step 3: Brute force SSH (~3 seconds)
        print("[SIMULATOR] [3/7] SSH brute force...")
        self._scenario_brute_force()
        time.sleep(2)

        # Step 4: DNS tunneling (~2 seconds)
        print("[SIMULATOR] [4/7] DNS tunneling...")
        self._scenario_dns_tunneling()
        time.sleep(2)

        # Step 5: Lateral movement (~2 seconds)
        print("[SIMULATOR] [5/7] Lateral movement...")
        self._scenario_lateral_movement()
        time.sleep(2)

        # Step 6: Data exfiltration (~3 seconds)
        print("[SIMULATOR] [6/7] Data exfiltration...")
        self._scenario_data_exfiltration()
        time.sleep(1)

        # Step 7: Start C2 beaconing (continuous)
        print("[SIMULATOR] [7/7] C2 beaconing started (continuous)...")
        self._start_c2_beacon()

        # Step 8: Repeat attacks cyclically for ongoing demo
        print("[SIMULATOR] === ENTERING CONTINUOUS ATTACK LOOP ===")
        self._continuous_attacks()

    def _attacker_join(self):
        """Attacker joins the network."""
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": self.attacker["mac"],
            "dst_mac": "FF:FF:FF:FF:FF:FF",
            "src_ip": self.attacker["ip"],
            "dst_ip": "255.255.255.255",
            "protocol": "ARP",
            "size": 42,
            "ttl": 64,
            "raw_info": {"arp_op": 1}
        })
        self.sensor.inject_packet({
            "timestamp": datetime.now().isoformat(),
            "src_mac": self.attacker["mac"],
            "dst_mac": "FF:FF:FF:FF:FF:FF",
            "src_ip": "0.0.0.0",
            "dst_ip": "255.255.255.255",
            "protocol": "DHCP",
            "src_port": 68,
            "dst_port": 67,
            "size": 300,
            "ttl": 64,
            "raw_info": {"dhcp_options": {"hostname": self.attacker["name"]}}
        })

    def _scenario_port_scan(self):
        """Aggressive port scan — hits many ports fast."""
        target = self.devices[1]  # Windows desktop
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                 443, 445, 593, 993, 995, 1433, 1723, 3306,
                 3389, 5432, 5900, 8080, 8443, 8888, 9090]

        for port in ports:
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": target["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": target["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": port,
                "protocol": "TCP",
                "size": 54,
                "ttl": 64,
                "flags": "S",
                "payload_size": 0,
                "raw_info": {}
            })
            time.sleep(random.uniform(0.03, 0.08))  # Very fast

    def _scenario_brute_force(self):
        """SSH brute force — rapid auth attempts."""
        target = self.devices[4]  # Ubuntu Server
        for i in range(12):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": target["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": target["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 22,
                "protocol": "SSH",
                "size": random.randint(100, 300),
                "ttl": 64,
                "flags": "PA",
                "payload_size": random.randint(50, 200),
                "raw_info": {}
            })
            time.sleep(random.uniform(0.15, 0.35))  # Fast

        # Also try RDP on Windows machine
        target2 = self.devices[1]
        for i in range(8):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": target2["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": target2["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 3389,
                "protocol": "RDP",
                "size": random.randint(100, 400),
                "ttl": 64,
                "flags": "PA",
                "payload_size": random.randint(50, 300),
                "raw_info": {}
            })
            time.sleep(random.uniform(0.2, 0.4))

    def _scenario_dns_tunneling(self):
        """DNS tunneling — many large DNS queries to suspicious domain."""
        encoded_domains = [
            "aGVsbG8gd29ybGQ.tunnel.evil-c2.net.",
            "ZGF0YSBleGZpbHQ.tunnel.evil-c2.net.",
            "c2VjcmV0IGtleQ.tunnel.evil-c2.net.",
            "cGFzc3dvcmQxMjM.tunnel.evil-c2.net.",
            "YWRtaW4gY3JlZHM.tunnel.evil-c2.net.",
            "dG9wIHNlY3JldA.tunnel.evil-c2.net.",
            "ZW5jcnlwdGVk.tunnel.evil-c2.net.",
        ]
        for i in range(55):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": self.gateway["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": "8.8.8.8",
                "src_port": random.randint(49152, 65535),
                "dst_port": 53,
                "protocol": "DNS",
                "size": random.randint(150, 350),  # Abnormally large
                "ttl": 64,
                "raw_info": {"dns_query": random.choice(encoded_domains)}
            })
            time.sleep(random.uniform(0.03, 0.06))  # Very fast bursts

    def _scenario_lateral_movement(self):
        """Lateral movement through the network."""
        server = self.devices[4]
        desktop = self.devices[1]
        iot = self.devices[3]
        printer = self.devices[5]

        # Attacker → Server (SSH)
        for i in range(12):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": server["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": server["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 22,
                "protocol": "SSH",
                "size": random.randint(200, 1000),
                "ttl": 64,
                "flags": "PA",
                "payload_size": random.randint(100, 800),
                "raw_info": {}
            })
            time.sleep(0.06)

        # Server → Desktop (SMB)
        for i in range(12):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": server["mac"],
                "dst_mac": desktop["mac"],
                "src_ip": server["ip"],
                "dst_ip": desktop["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 445,
                "protocol": "SMB",
                "size": random.randint(200, 1500),
                "ttl": 63,
                "flags": "PA",
                "payload_size": random.randint(100, 1200),
                "raw_info": {}
            })
            time.sleep(0.06)

        # Desktop → IoT camera (HTTP)
        for i in range(6):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": desktop["mac"],
                "dst_mac": iot["mac"],
                "src_ip": desktop["ip"],
                "dst_ip": iot["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 80,
                "protocol": "HTTP",
                "size": random.randint(200, 1000),
                "ttl": 127,
                "flags": "PA",
                "payload_size": random.randint(100, 800),
                "raw_info": {}
            })
            time.sleep(0.06)

        # Desktop → Printer (lateral)
        for i in range(4):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": desktop["mac"],
                "dst_mac": printer["mac"],
                "src_ip": desktop["ip"],
                "dst_ip": printer["ip"],
                "src_port": random.randint(49152, 65535),
                "dst_port": 9100,
                "protocol": "TCP",
                "size": random.randint(200, 800),
                "ttl": 127,
                "flags": "PA",
                "payload_size": random.randint(100, 600),
                "raw_info": {}
            })
            time.sleep(0.06)

    def _scenario_data_exfiltration(self):
        """Data exfiltration — large data transfer to C2."""
        c2_ip = self.c2_beacon_ip
        for i in range(80):
            if not self.running:
                return
            self.sensor.inject_packet({
                "timestamp": datetime.now().isoformat(),
                "src_mac": self.attacker["mac"],
                "dst_mac": self.gateway["mac"],
                "src_ip": self.attacker["ip"],
                "dst_ip": c2_ip,
                "src_port": random.randint(49152, 65535),
                "dst_port": 443,
                "protocol": "HTTPS",
                "size": random.randint(1200, 1500),
                "ttl": 64,
                "flags": "PA",
                "payload_size": random.randint(1000, 1400),
                "raw_info": {}
            })
            time.sleep(0.03)

    def _start_c2_beacon(self):
        """Start C2 beaconing in a separate thread — periodic callbacks."""
        def beacon_loop():
            while self.running:
                self.sensor.inject_packet({
                    "timestamp": datetime.now().isoformat(),
                    "src_mac": self.attacker["mac"],
                    "dst_mac": self.gateway["mac"],
                    "src_ip": self.attacker["ip"],
                    "dst_ip": self.c2_beacon_ip,
                    "src_port": random.randint(49152, 65535),
                    "dst_port": 4444,
                    "protocol": "TCP",
                    "size": random.randint(64, 200),
                    "ttl": 64,
                    "flags": "PA",
                    "payload_size": random.randint(10, 80),
                    "raw_info": {}
                })
                # Regular interval with tiny jitter (~30s ± 2s)
                time.sleep(random.uniform(28, 32))

        self._beacon_thread = threading.Thread(target=beacon_loop, daemon=True)
        self._beacon_thread.start()

    def _continuous_attacks(self):
        """After initial demo, cycle through attacks continuously."""
        attack_cycle = [
            ("port_scan", 8),
            ("brute_force", 8),
            ("dns_tunneling", 6),
            ("lateral_movement", 6),
            ("data_exfiltration", 6),
            ("c2_contact", 4),
        ]

        while self.running:
            for scenario_name, delay in attack_cycle:
                if not self.running:
                    return
                time.sleep(delay)
                if not self.running:
                    return

                if scenario_name == "port_scan":
                    # Scan a different target each time
                    target = random.choice(self.devices)
                    ports = random.sample(
                        [21, 22, 23, 80, 443, 445, 3306, 3389, 5432, 8080, 8443, 9200],
                        k=random.randint(8, 12)
                    )
                    for port in ports:
                        if not self.running: return
                        self.sensor.inject_packet({
                            "timestamp": datetime.now().isoformat(),
                            "src_mac": self.attacker["mac"],
                            "dst_mac": target["mac"],
                            "src_ip": self.attacker["ip"],
                            "dst_ip": target["ip"],
                            "src_port": random.randint(49152, 65535),
                            "dst_port": port,
                            "protocol": "TCP",
                            "size": 54, "ttl": 64, "flags": "S",
                            "payload_size": 0, "raw_info": {}
                        })
                        time.sleep(0.05)

                elif scenario_name == "brute_force":
                    self._scenario_brute_force()

                elif scenario_name == "dns_tunneling":
                    self._scenario_dns_tunneling()

                elif scenario_name == "lateral_movement":
                    self._scenario_lateral_movement()

                elif scenario_name == "data_exfiltration":
                    self._scenario_data_exfiltration()

                elif scenario_name == "c2_contact":
                    for bad_ip in self.bad_external_ips[:3]:
                        if not self.running: return
                        self.sensor.inject_packet({
                            "timestamp": datetime.now().isoformat(),
                            "src_mac": self.attacker["mac"],
                            "dst_mac": self.gateway["mac"],
                            "src_ip": self.attacker["ip"],
                            "dst_ip": bad_ip,
                            "src_port": random.randint(49152, 65535),
                            "dst_port": random.choice([443, 4444, 8080]),
                            "protocol": "TCP",
                            "size": random.randint(100, 500),
                            "ttl": 64, "flags": "S",
                            "payload_size": 0, "raw_info": {}
                        })
                        time.sleep(0.3)

    def _get_ttl(self, os_name):
        """Get typical TTL for an OS."""
        if "linux" in os_name.lower() or "mac" in os_name.lower():
            return 64
        elif "windows" in os_name.lower():
            return 128
        else:
            return 64
