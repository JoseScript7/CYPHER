#!/usr/bin/env python3
"""
PROBE - Multi-Threat Real-Time Attack Simulator
===============================================
Deploys 5 distinct continuous attack streams to illuminate the PROBE dashboard.
Run this on your EC2 instance (with Ngrok setup) or locally.

Usage:
  python3 live_attack.py <PROBE_SERVER_IP>
"""

import sys, time, json, random, threading
from urllib import request
from datetime import datetime

# ================= Configuration =================
# If running from EC2 directly to laptop without Ngrok, this won't work.
# Replace this URL with your Ngrok url ONLY if running from EC2.
# Otherwise, keep it as http://{target_ip}:5000/api/ingest
NGROK_URL = None # Set to "https://YOUR_NGROK_URL.ngrok-free.app/api/ingest" if using EC2->Ngrok
# =================================================

def send_packet(target_ip, src_ip, dst_port, protocol, size, flags=""):
    url = NGROK_URL if NGROK_URL else f"http://{target_ip}:5000/api/ingest"
    
    packet_data = {
        "timestamp": datetime.now().isoformat(),
        "src_mac": f"00:1A:2B:3C:{random.randint(10,99)}:{random.randint(10,99)}",
        "dst_mac": "00:00:00:00:00:00",
        "src_ip": src_ip,
        "dst_ip": "192.168.1.50", # Simulated internal target
        "src_port": random.randint(1024, 65000),
        "dst_port": dst_port,
        "protocol": protocol,
        "ttl": random.randint(40, 128),
        "size": size,
        "flags": flags,
        "payload_size": max(0, size - 40),
        "raw_info": {}
    }
    try:
        req = request.Request(url, data=json.dumps(packet_data).encode('utf-8'), 
                              headers={'Content-Type': 'application/json'})
        request.urlopen(req, timeout=1)
    except Exception: pass

# --- ATTACK THREADS ---

def attack_ddos(target_ip):
    """Simulates a massive Volumetric SYN Flood from multiple global IPs"""
    print("[\033[91mSTARTING\033[0m] Global SYN Flood (DDoS)")
    while True:
        fake_ip = f"{random.randint(1,200)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
        send_packet(target_ip, fake_ip, 80, "TCP", 64, "S")
        send_packet(target_ip, fake_ip, 443, "TCP", 64, "S")
        time.sleep(0.01) # Extremely fast

def attack_sqli(target_ip):
    """Simulates a targeted SQL Injection attack on port 3306"""
    print("[\033[93mSTARTING\033[0m] Targeted SQL Injection Brute Force")
    attacker = "185.15.22.9" # Russian IP block
    while True:
        send_packet(target_ip, attacker, 3306, "TCP", random.randint(200, 800), "PA")
        time.sleep(0.5)

def attack_port_scan(target_ip):
    """Simulates a slow Nmap stealth scan sweeping all ports"""
    print("[\033[94mSTARTING\033[0m] Stealth Nmap Port Scan")
    attacker = "113.10.4.19" # Chinese IP block
    port = 1
    while True:
        send_packet(target_ip, attacker, port, "TCP", 60, "S")
        port = (port + 1) % 65535
        if port == 0: port = 1
        time.sleep(0.05)

def attack_dns_tunnel(target_ip):
    """Simulates DNS Data Exfiltration"""
    print("[\033[95mSTARTING\033[0m] DNS Tunneling / Exfiltration")
    attacker = "45.33.22.11"
    while True:
        send_packet(target_ip, attacker, 53, "UDP", random.randint(100, 300), "")
        time.sleep(0.2)
        
def normal_traffic(target_ip):
    """Simulates normal background HTTP/HTTPS web traffic to keep stats looking realistic"""
    print("[\033[92mSTARTING\033[0m] Normal Background User Traffic")
    while True:
        employee_ip = f"192.168.1.{random.randint(100, 150)}"
        send_packet(target_ip, employee_ip, 443, "TCP", random.randint(1000, 5000), "A")
        send_packet(target_ip, employee_ip, 80, "TCP", random.randint(500, 2000), "A")
        time.sleep(0.1)

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 live_attack.py <PROBE_SERVER_IP>")
        sys.exit(1)
        
    target_ip = sys.argv[1]
    
    print("\n=======================================================")
    print("  PROBE — REAL-TIME MULTI-VECTOR ATTACK GENERATOR")
    print("=======================================================\n")
    print("This script will spawn 5 parallel threads generating high-volume")
    print("malicious and normal traffic to saturate your PROBE dashboard.")
    print("Press CTRL+C at any time to stop the attacks.\n")
    
    time.sleep(2)
    
    threads = [
        threading.Thread(target=attack_ddos, args=(target_ip,), daemon=True),
        threading.Thread(target=attack_sqli, args=(target_ip,), daemon=True),
        threading.Thread(target=attack_port_scan, args=(target_ip,), daemon=True),
        threading.Thread(target=attack_dns_tunnel, args=(target_ip,), daemon=True),
        threading.Thread(target=normal_traffic, args=(target_ip,), daemon=True)
    ]
    
    for t in threads:
        t.start()
        
    try:
        # Keep main thread alive while daemons pump out packets
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n[\033[92mSTOPPED\033[0m] All attack streams halted.")
        sys.exit(0)

if __name__ == "__main__":
    main()
