# PROBE — Live Network Capture Guide

## Detect Your Team's Real Devices (The Demo That Wins Hackathons)

This guide shows how to make PROBE **detect your teammates' phones, laptops, and devices** on the same Wi-Fi network — no simulation needed.

---

## Quick Start (2 Minutes)

### Step 1: Find Your Wi-Fi Interface Name

```powershell
# On Windows (PowerShell):
Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | Format-Table Name, InterfaceDescription

# Look for something like: "Wi-Fi" or "Ethernet"
```

### Step 2: Install Npcap (Windows Only)

PROBE needs packet capture capability on Windows:
1. Download Npcap from https://npcap.com/#download
2. Install with **"WinPcap API-compatible Mode"** checked
3. Restart your terminal

### Step 3: Run PROBE in Live Mode

```powershell
# Run as Administrator (REQUIRED for live capture)
python app.py --mode live --interface "Wi-Fi" --port 5000
```

### Step 4: Open Dashboard

```
http://localhost:5000
```

---

## What the Judges See

When teammates connect to the **same Wi-Fi network** as your laptop:

| Device | What PROBE Shows |
|--------|-----------------|
| Teammate's phone | iPhone / Samsung detected via MAC vendor lookup |
| Teammate's laptop | MacBook / Dell / HP with OS fingerprint |
| IoT devices | Smart watches, printers auto-detected |
| Your laptop | Detected as monitoring station |

PROBE will automatically:
- **Discover** every device on the network via ARP, DNS, DHCP packets
- **Fingerprint** each device (vendor, OS, hostname)
- **Track** all connections (which websites, which IPs)
- **Detect** any suspicious patterns (port scans, brute force, unusual traffic)
- **Map** the full network topology with device-to-device connections

---

## Demo Script for Judges (90 Seconds)

### Act 1: "We're monitoring a live network" (20s)
- Show the dashboard with real devices populating
- "PROBE passively detects every device on this network without installing anything"
- Point to topology showing real devices with vendor names

### Act 2: "Now we'll simulate an attack" (30s)
- Click **Simulate Attack** > **Full Attack Chain**
- Watch alerts stream in real-time
- Navigate to **Kill Chain** — show progression through attack stages
- "PROBE maps every alert to the MITRE ATT&CK framework"

### Act 3: "Active defense" (20s)
- Go to **Active Defense**
- Click **Block Highest Threat Device**
- "PROBE can terminate malicious connections in real-time"

### Act 4: "Forensic investigation" (20s)
- Go to **DFIR Report**
- Select the attacker device
- Generate report
- "We produce court-grade forensic reports with evidence chains"

---

## Hybrid Mode: Real Devices + Simulated Attacks

The most impressive demo uses **both**:

```powershell
# Start in live mode to detect real devices
python app.py --mode live --interface "Wi-Fi" --port 5000
```

The simulation button still works in live mode — you can trigger simulated attacks while also seeing real network traffic. This gives you:

- **Real devices** visible in topology (your team's phones and laptops)
- **Simulated attacks** for dramatic effect (port scans, brute force, exfiltration)
- **Best of both worlds** for the demo

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| "No libpcap provider available" | Install Npcap (npcap.com) |
| "Permission denied" | Run PowerShell as Administrator |
| No devices showing up | Make sure you're on the same Wi-Fi as teammates |
| Wrong interface | Try `python app.py --mode live --interface "Ethernet"` |
| Still no traffic | Check Windows Firewall isn't blocking Python |

---

## For Mac/Linux

```bash
# Mac
sudo python3 app.py --mode live --interface "en0" --port 5000

# Linux
sudo python3 app.py --mode live --interface "wlan0" --port 5000
```

> Sudo is required for raw packet capture on Unix systems.
