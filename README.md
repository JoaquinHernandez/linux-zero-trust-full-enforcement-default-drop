# linux-zero-trust-full-enforcement-default-drop
99% Security Hardening Drop by default


# Linux Zero-Trust & Full Enforcement (Default DROP)
<img width="1185" height="674" alt="image" src="https://github.com/user-attachments/assets/ffbf03af-54db-4fa8-8072-dda9e47b59f0" />


![Linux Zero-Trust Power Security Banner](readme_banner.png)

A production-grade, Zero-Trust Architecture (ZTA) baseline for Ubuntu 24.04 / 26.04 LTS servers. Built on "Never Trust, Always Verify" principles, this stack enforces **Default DROP** on both ingress and egress network paths, kernel attack-surface reduction, mandatory multifactor authentication, and automated threat blackholing.

## Core Zero-Trust & Full Enforcement Pillars

| Domain | Policy | Implementation |
| :--- | :--- | :--- |
| **Ingress Network** | **Default DROP** | Allows only TCP `22`, `80`, `443`, loopback, and established. Everything else is silently dropped. |
| **Egress Network** | **Default DROP** | Blocks reverse shells and data exfiltration. Whitelists only DNS (`53`), HTTP/HTTPS (`80/443`), NTP (`123`), loopback, and established. |
| **IPv6** | **Default DROP** | Complete default `DROP` on all IPv6 chains (`INPUT`, `FORWARD`, `OUTPUT`). |
| **Identity & Auth** | **MFA Enforced** | Mandatory SSH Key + Google Authenticator (TOTP), `PermitRootLogin no`, Password Auth disabled, 5-minute idle timeout. |
| **Kernel / OS** | **Hardened Core** | Strict `sysctl` anti-spoofing, BPF restrictions, protected symlinks/hardlinks, AppArmor, and `auditd`. |
| **WAF / Web** | **Full Blocking** | Nginx + ModSecurity v3 (OWASP CRS) active blocking + silent `444` drop on scanners. |
| **Intrusion Prevention** | **Blackhole DROP** | Fail2ban silently drops attackers at `iptables`; `recidive` jail issues 30-day bans. |

## Quick Start

```bash
git clone [https://github.com/JoaquinHernandez/linux-zero-trust-full-enforcement-default-drop.git](https://github.com/JoaquinHernandez/linux-zero-trust-full-enforcement-default-drop.git)
cd linux-zero-trust-full-enforcement-default-drop
chmod +x install.sh scripts/security_audit.sh
sudo ./install.sh <your-non-root-user>
```

> **WARNING:** Keep your active SSH terminal open and test logging in via a **second terminal** (SSH key + 6-digit verification code) before disconnecting.

## Enable WAF on Your Nginx Site
Add this line inside your `server { ... }` block in `/etc/nginx/sites-available/<your-site>`:
```nginx
include snippets/hardening.conf;
```
Validate and reload:
```bash
sudo nginx -t && sudo systemctl reload nginx
```

## Offensive Pentesting & Verification with Sn1per

### 1. Install Sn1per
```bash
sudo git clone [https://github.com/1N3/Sn1per.git](https://github.com/1N3/Sn1per.git) /opt/sn1per
cd /opt/sn1per && sudo ./install.sh
```

### 2. Verify Your Hardening
* **Local Self-Audit:** `sudo sniper -t 127.0.0.1 -m fly`
* **External Attack Surface Test:** `sudo sniper -t <YOUR_SERVER_IP>`
* **Web App & ModSecurity WAF Audit:** `sudo sniper -t <YOUR_SERVER_IP> -m web`
* **Stealth Recon Test:** `sudo sniper -t <YOUR_SERVER_IP> -m stealth`
* **Full 65,535-Port Audit:** `sudo sniper -t <YOUR_SERVER_IP> -m full`
* **View Reports:** `ls -la /usr/share/sniper/loot/workspaces/`

## Run the Zero-Trust Security Audit
```bash
sudo ./scripts/security_audit.sh
```

Push to GitHub
Create a new empty public repository named linux-zero-trust-full-enforcement-default-drop at [github.com/new](https://github.com/new) (do not initialize with a README).

Save the Power Security banner image into the root folder as readme_banner.png.

Commit and push:

Bash
git init -b main
git add .
git commit -m "Initial release: Linux Zero-Trust & Full Enforcement (Default DROP)"
git remote add origin https://github.com/JoaquinHernandez/linux-zero-trust-full-enforcement-default-drop.git
git push -u origin main
