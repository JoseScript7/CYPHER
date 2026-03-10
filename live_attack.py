#!/usr/bin/env python3
"""
PROBE - Live Attack Simulation Script (Agent Telemetry Mode)
Run this on your EC2 instance. It perfectly simulates network traffic
and sends telemetry directly to PROBE's ingestion API, bypassing 
Windows Kernel Npcap issues.

Usage: 
    python3 live_attack.py <TARGET_IP_WHERE_PROBE_IS_RUNNING>
"""

import sys
import socket
import time
import json
import threading
from urllib import request, error
from datetime import datetime

# Fake MAC for the EC2 Instance to track it in PROBE
EC2_MAC = "DE:AD:BE:EF:00:01"
EC2_IP = "54.211.83.9" # Simulated AWS IP

def send_telemetry(target_ip, dst_port, protocol, size, flags=""):
    """Sends packet telemetry to PROBE's API endpoint."""
    url = f"http://{target_ip}:5000/api/ingest"
    
    packet_data = {
        "timestamp": datetime.now().isoformat(),
        "src_mac": EC2_MAC,
        "dst_mac": "00:00:00:00:00:00",
        "src_ip": EC2_IP,
        "dst_ip": target_ip,
        "src_port": 45123,
        "dst_port": dst_port,
        "protocol": protocol,
        "ttl": 64,
        "size": size,
        "flags": flags,
        "payload_size": size - 40,
        "raw_info": {}
    }
    
    try:
        req = request.Request(url, data=json.dumps(packet_data).encode('utf-8'), 
                              headers={'Content-Type': 'application/json'})
        request.urlopen(req, timeout=1)
    except Exception as e:
        pass # Ignore failure if server isn't ready
        
def print_status(msg):
    print(f"[\033[91mATTACK\033[0m] {msg}")

def port_scan(target_ip):
    """Triggers T1595: Active Scanning"""
    print_status(f"Starting rapid port scan against {target_ip}...")
    ports = [21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 5432, 8080]
    for port in ports:
        send_telemetry(target_ip, port, "TCP", 60, "S")
        time.sleep(0.05)
    print_status("Port scan complete.")

def brute_force(target_ip):
    """Triggers T1110: Brute Force (SSH)"""
    print_status(f"Initiating SSH brute force against {target_ip}...")
    for i in range(12):
        send_telemetry(target_ip, 22, "TCP", 120, "PA")
        time.sleep(0.1)
    print_status("Brute force attempts complete.")

def connection_flood(target_ip):
    """Triggers T1499: Endpoint DoS (Connection Flood)"""
    print_status(f"Launching HTTP connection flood against {target_ip}...")
    def flood():
        for _ in range(40):
            send_telemetry(target_ip, 80, "TCP", 64, "S")
            time.sleep(0.02)
    
    threads = []
    for i in range(4): # Fast concurrent connections
        t = threading.Thread(target=flood)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    print_status("Connection flood complete.")

def c2_beacon(target_ip):
    """Triggers T1571: C2 Beaconing"""
    print_status(f"Establishing C2 Beacon (Port 4444) to {target_ip}...")
    for _ in range(6):
        send_telemetry(target_ip, 4444, "TCP", 200, "PA")
        time.sleep(2.1) # Exactly ~2.1s interval for stddev math rules
    print_status("C2 Beacon complete.")

def dns_tunnel(target_ip):
    """Triggers T1071.004: DNS Tunneling"""
    print_status(f"Starting DNS Tunneling payload against {target_ip}...")
    for i in range(50): # Needs >40 queries
        send_telemetry(target_ip, 53, "UDP", 250)
        time.sleep(0.05)
    print_status("DNS Tunneling complete.")

def main():
    print("""
    ======================================
      PROBE - LIVE ATTACK EXECUTOR
    ======================================
    """)
    if len(sys.argv) != 2:
        print("Usage: python3 live_attack.py <PROBE_SERVER_IP>")
        sys.exit(1)

    target_ip = sys.argv[1]
    
    # 1. Recon
    port_scan(target_ip)
    time.sleep(1)
    
    # 2. Brute Force
    brute_force(target_ip)
    time.sleep(1)
    
    # 3. DDoS / Impact
    connection_flood(target_ip)
    time.sleep(1)

    # 4. Command & Control
    dns_tunnel(target_ip)
    
    # 5. C2 Beacon (Takes ~15 seconds)
    c2_beacon(target_ip)

    print("\n[\033[92mSUCCESS\033[0m] Attack sequence completed. Check the PROBE dashboard.")

if __name__ == "__main__":
    main()
