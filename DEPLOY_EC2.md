# PROBE — EC2 Deployment Guide

Deploy PROBE to an AWS EC2 instance so **anyone can access the live demo via a public URL**.

---

## Quick Start (5 Minutes)

### 1. Launch EC2 Instance

- **AMI**: Ubuntu 22.04 LTS (or Amazon Linux 2023)
- **Instance type**: `t2.micro` (free tier) or `t3.small` for better performance
- **Storage**: 8 GB (default)
- **Security Group**: Open these ports:

| Port | Protocol | Source    | Purpose          |
|------|----------|-----------|------------------|
| 22   | TCP      | Your IP   | SSH access       |
| 5000 | TCP      | 0.0.0.0/0 | PROBE dashboard  |

### 2. SSH Into Your Instance

```bash
ssh -i your-key.pem ubuntu@<EC2-PUBLIC-IP>
```

### 3. Install Dependencies

```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install Python 3.10+
sudo apt install -y python3 python3-pip python3-venv git

# Clone your code (or upload via SCP)
git clone <your-repo-url> PROBE
cd PROBE

# Or upload from your laptop:
# scp -i your-key.pem -r c:\Users\admin\CYPHER\* ubuntu@<EC2-IP>:~/PROBE/
```

### 4. Install Python Packages

```bash
cd ~/PROBE
pip3 install flask flask-socketio flask-cors
```

### 5. Run PROBE

```bash
# Run in simulate mode (no pcap needed!)
python3 app.py --mode simulate --host 0.0.0.0 --port 5000
```

### 6. Access the Dashboard

Open in any browser:

```
http://<EC2-PUBLIC-IP>:5000
```

Share this URL with judges, teammates, or anyone!

---

## Run in Background (Stays Running After SSH Disconnect)

```bash
# Option 1: nohup
nohup python3 app.py --mode simulate --host 0.0.0.0 --port 5000 &

# Option 2: screen (recommended)
sudo apt install -y screen
screen -S probe
python3 app.py --mode simulate --host 0.0.0.0 --port 5000
# Press Ctrl+A, then D to detach
# Reconnect later: screen -r probe

# Option 3: tmux
tmux new -s probe
python3 app.py --mode simulate --host 0.0.0.0 --port 5000
# Press Ctrl+B, then D to detach
```

---

## Important: Bind to 0.0.0.0

Your `app.py` must listen on `0.0.0.0` (all interfaces), not `127.0.0.1`.

In `app.py`, the `socketio.run()` call should use:

```python
socketio.run(app, host="0.0.0.0", port=args.port, ...)
```

This is already configured correctly in your code.

---

## Optional: Use Port 80 (No Port Number in URL)

```bash
# Redirect port 80 → 5000
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 5000

# Now accessible at: http://<EC2-PUBLIC-IP>/
```

---

## Demo Workflow for Judges

1. Share the URL: `http://<EC2-PUBLIC-IP>:5000`
2. Dashboard loads with live traffic streaming
3. Click **⚡ Simulate Attack** → select **Full Attack Chain**
4. Watch alerts populate in real-time
5. Navigate to **Kill Chain** → show attack lifecycle progression
6. Navigate to **Threat Alerts** → show MITRE ATT&CK badges
7. Navigate to **DFIR Report** → generate forensic investigation report
8. Show **Network Graph** → animated topology with threat scores

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| Cannot access dashboard | Check Security Group has port 5000 open to 0.0.0.0/0 |
| Connection refused | Make sure app.py uses `host="0.0.0.0"` |
| Slow performance | Use `t3.small` instead of `t2.micro` |
| Python not found | Install with `sudo apt install python3 python3-pip` |

---

## EC2 as Real Attacker (Live Attack Demo)

If you want the EC2 instance to **attack your laptop running PROBE**, follow this setup:

### Architecture

```
EC2 (Attacker - Kali tools)     Your Laptop (Victim + PROBE)
       |                              |
       |--- sends attack traffic ---> |
       |                              |--- PROBE detects & shows alerts
```

### Step 1: Run PROBE on Your Laptop

```bash
python app.py --mode live --interface "Wi-Fi" --port 5000
# or use simulate mode for guaranteed alerts:
python app.py --mode simulate --port 5000
```

### Step 2: Install Attack Tools on EC2

```bash
sudo apt update
sudo apt install -y nmap hping3 hydra netcat-openbsd
```

### Step 3: Launch Attacks from EC2

> ⚠️ Only run these against YOUR OWN laptop IP. Never attack systems you don't own.

```bash
# Get your laptop's public IP
YOUR_LAPTOP_IP="<your-public-ip>"

# 1. Port Scan (Reconnaissance) — PROBE detects as T1595
nmap -sS -T4 $YOUR_LAPTOP_IP

# 2. SYN Flood (Connection Flood) — PROBE detects as T1499
sudo hping3 -S --flood -p 80 $YOUR_LAPTOP_IP

# 3. SSH Brute Force (Credential Access) — PROBE detects as T1110
hydra -l admin -P /usr/share/wordlists/rockyou.txt $YOUR_LAPTOP_IP ssh

# 4. Large Data Transfer (Exfiltration) — PROBE detects as T1041
dd if=/dev/urandom bs=1M count=50 | nc $YOUR_LAPTOP_IP 9999
```

### Important Notes

- Your laptop must have **firewall ports open** to receive traffic from EC2
- For hackathon demo: **simulate mode is recommended** — it generates all attack types with guaranteed detection
- For live capture: you need admin/root privileges and libpcap installed
- The simulate mode is **equally impressive** for judges — it shows the same alerts, kill chain, and forensic reports

