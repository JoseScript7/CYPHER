# How to Allow EC2 to Attack Your Laptop Properly

Ah, Ngrok recently made accounts mandatory for port forwarding! Here is exactly what you need to paste and do.

There are **two methods** below. **METHOD 2 (Tailscale) is highly recommended** because Ngrok forces us to use only 1 port, which breaks the DNS Tunnel (UDP) and SSH Brute Force (Port 22) detection rules.

---

## METHOD 1: The Ngrok Fix (What you tried)
If you specifically want to continue with Ngrok, here are the exact commands:

**Step 1. Get Your Token**
1. Go to: [https://dashboard.ngrok.com/signup](https://dashboard.ngrok.com/signup) and make a free account.
2. Once logged in, copy your Authtoken from your dashboard.

**Step 2. Bind the Token on your Laptop**
Open Windows PowerShell and paste this (replace `<YOUR_TOKEN>`):
```powershell
.\ngrok config add-authtoken <YOUR_TOKEN>
```

**Step 3. Start the Tunnel**
```powershell
.\ngrok tcp 80
```
*(Look at the output, it will say something like: `tcp://0.tcp.ngrok.io:14256`)*

**Step 4. EC2 Attack Command**
Go to your AWS EC2 terminal and paste this (replace the ngrok address with yours, but remove `tcp://`):
```bash
python3 live_attack.py 0.tcp.ngrok.io
```

*(Warning: Because Ngrok free tier only allows 1 TCP port, the DNS UDP tunnel and C2 Beacon rules may be skipped by PROBE).*

---

## METHOD 2: The VPN Way (Best for Hackathons & Full Detection)
Because PROBE is a highly advanced behavioral engine, it relies on looking at different ports (Port 22 for SSH, Port 53 for DNS, Port 4444 for C2). **Tailscale** puts your EC2 instance and your Laptop on the same virtual network instantly, allowing ALL attacks to work perfectly.

**Step 1. On your Windows Laptop**
1. Download and install [https://tailscale.com/download/windows](https://tailscale.com/download/windows)
2. Log in with Google/GitHub.
3. Your laptop will be given an IP like `100.115.x.x`

**Step 2. On your AWS EC2 Instance**
Paste this into your EC2 terminal to install Tailscale:
```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```
Log in with the same account. 

**Step 3. Attack!**
Now, in your EC2 terminal, paste the exact attack command using your Windows Laptop's new `100.x.x.x` IP address:
```bash
python3 live_attack.py 100.115.x.x
```

Because they are on the same virtual Tailscale network, your home router is bypassed, and **every single MITRE attack rule** will light up perfectly on your PROBE dashboard!
