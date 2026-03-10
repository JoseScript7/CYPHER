#!/usr/bin/env python3
"""
PROBE - EC2 AI Scout Camera Attack Simulator
=============================================

This script simulates an automated AI recon agent running from a compromised
EC2 instance. It scans the internal network, explicitly hunts for connected
IoT cameras (RTSP, ONVIF, MJPEG, Admin panels), and attempts to exploit them
to exfiltrate live video feeds.

When run, this script sends telemetry directly to PROBE's ingestion API.
PROBE's AI Deception Engine will detect this specific behavior, predict 
the "Camera Recon" intent, build an attacker profile, and instantly log 
the evidence in the dashboard.

Usage: 
    python3 ec2_camera_attack.py <PROBE_SERVER_IP>
"""

import sys
import time
import json
import random
import threading
from urllib import request
from datetime import datetime

# Simulated attacker identity (EC2 Instance)
ATTACKER_MAC = "DE:AD:BE:EF:00:01"
ATTACKER_IP = "54.211.83.9"  # AWS US-East-1 IP

def send_packet(target_ip, dst_port, protocol, size, flags=""):
    """Sends packet telemetry to PROBE's API endpoint."""
    # Send attack telemetry through the secure Ngrok tunnel back to your laptop
    url = "https://unarrogated-overhostilely-tiana.ngrok-free.dev/api/ingest"
    
    packet_data = {
        "timestamp": datetime.now().isoformat(),
        "src_mac": ATTACKER_MAC,
        "dst_mac": "00:00:00:00:00:00",
        "src_ip": ATTACKER_IP,
        "dst_ip": target_ip,
        "src_port": random.randint(40000, 65000),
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
    except Exception:
        pass # Ignore if PROBE isn't reachable

def print_step(msg):
    print(f"[\033[93mAI SCOUT\033[0m] {msg}")

def print_exploit(msg):
    print(f"[\033[91mEXPLOIT\033[0m] {msg}")

def stage_1_network_discovery(target_ip):
    """
    Simulates initial network discovery. The AI scout maps the local segment.
    """
    print_step(f"Stage 1: Mapping internal subnet (192.168.1.0/24)...")
    
    # Simulate scanning a few common ports across random IPs to blend in
    for _ in range(15):
        simulated_target = f"192.168.1.{random.randint(10, 250)}"
        send_packet(target_ip, 80, "TCP", 60, "S")
        send_packet(target_ip, 443, "TCP", 60, "S")
        time.sleep(0.1)
    
    # Hit our actual PROBE instance to trigger the intent model
    # The AI Deception Engine sees [22, 80, 443] initially
    send_packet(target_ip, 22, "TCP", 60, "S")
    send_packet(target_ip, 80, "TCP", 60, "S")
    send_packet(target_ip, 443, "TCP", 60, "S")
    time.sleep(1)

def stage_2_camera_hunting(target_ip):
    """
    The agent actively hunts for IP cameras using specific ports.
    This triggers PROBE's intent prediction (T1595.002).
    """
    print_step("Stage 2: Hunting for IoT surveillance systems...")
    camera_ports = [
        554,   # RTSP Stream
        3702,  # ONVIF WS-Discovery
        8081,  # MJPEG Stream
        8899,  # IP Camera generic
        37777, # Dahua proprietary
        34567, # Xmeye proprietary
    ]
    
    # Rapid sequential scan of camera ports triggers the AI
    for port in camera_ports:
        print_step(f"  -> Scanning for port {port} (Camera Service)")
        protocol = "UDP" if port == 3702 else "TCP"
        send_packet(target_ip, port, protocol, 60, "S")
        time.sleep(0.2)
    time.sleep(1.5)

def stage_3_exploit_honeypots(target_ip):
    """
    The agent attempts to brute force or access the fake camera feeds.
    This triggers the Active Traps in the AI Deception Engine.
    """
    print_step("Stage 3: Attempting to access discovered cameras...")
    
    # 1. Attempt RTSP feed access (Hits RTSP Trap)
    print_exploit("Connecting to RTSP feed [port 554]... sending DESCRIBE payload")
    send_packet(target_ip, 554, "TCP", 185, "PA") # DESCRIBE simulated packet
    time.sleep(0.5)
    print_exploit("Authenticating and sending SETUP payload...")
    send_packet(target_ip, 554, "TCP", 210, "PA")
    time.sleep(0.5)

    # 2. Attempt Web Admin brute force (Hits Camera Admin Trap)
    print_exploit("Found camera web admin [port 80]... launching dictionary attack")
    for _ in range(5):
        send_packet(target_ip, 80, "TCP", 145, "PA") # HTTP POST login attempt
        time.sleep(0.3)

    # 3. ONVIF Enumeration (Hits ONVIF Trap)
    print_exploit("Extracting camera profiles via ONVIF [port 3702]...")
    send_packet(target_ip, 3702, "UDP", 450, "") # GetProfiles payload
    time.sleep(0.5)

    # 4. Search for sensitive credentials in the network (Hits Canary Token)
    print_exploit("Searching file shares for configuration backups and API keys...")
    print_exploit("Found 'cam-admin-token.txt'. Attempting to use credential.")
    send_packet(target_ip, 8080, "TCP", 300, "PA") # Simulated API call with canary token
    time.sleep(1)

def stage_4_exfiltration(target_ip):
    """
    Simulates streaming video data out to the EC2 C2 server.
    """
    print_step("Stage 4: Exfiltrating live video streams to C2 (AWS US-East-1)...")
    
    def stream_data():
        for _ in range(20):
            send_packet(target_ip, 554, "TCP", random.randint(800, 1400), "A")
            time.sleep(0.1)
            
    # Run multiple streams concurrently to look like a multi-cam dump
    threads = [threading.Thread(target=stream_data) for _ in range(3)]
    for t in threads: t.start()
    for t in threads: t.join()

    print_step("Exfiltration complete.")

def main():
    print("""
    ========================================================
       EC2 AI SCOUT — TARGET: IoT CAMERAS & SURVEILLANCE
    ========================================================
    """)
    if len(sys.argv) != 2:
        print("Usage: python3 ec2_camera_attack.py <PROBE_SERVER_IP>")
        sys.exit(1)

    target_ip = sys.argv[1]
    
    try:
        stage_1_network_discovery(target_ip)
        stage_2_camera_hunting(target_ip)
        stage_3_exploit_honeypots(target_ip)
        stage_4_exfiltration(target_ip)
        
        print("\n[\033[92mCOMPLETE\033[0m] AI Agent sequence finished.")
        print("\n--> Check the PROBE 'AI Deception Engine' dashboard.")
        print("--> The AI should have predicted 'IoT Cameras / Surveillance'.")
        print("--> The Attacker Profile should show 'IoT/Camera Exploitation Agent'.")
        
    except KeyboardInterrupt:
        print("\nAborted.")

if __name__ == "__main__":
    main()
