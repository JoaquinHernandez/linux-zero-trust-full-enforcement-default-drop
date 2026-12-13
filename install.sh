#!/usr/bin/env bash
# Linux Zero-Trust & Full Enforcement (Default DROP) Installer
# Configures: IPv4/IPv6 Ingress & Egress Default-DROP, Sysctl Hardening,
# Nginx + ModSecurity WAF (OWASP CRS), Fail2ban DROP mode, Auditd, and SSH + PAM MFA.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo ./install.sh <non-root-ssh-username>"
  exit 1
fi

SSH_USER="${1:-${SUDO_USER:-}}"
if [[ -z "$SSH_USER" || "$SSH_USER" == "root" ]]; then
  echo "Usage: sudo ./install.sh <non-root-ssh-username>"
  exit 1
fi

if ! id "$SSH_USER" &>/dev/null; then
  echo "Error: User '$SSH_USER' does not exist on this system."
  exit 1
fi

BACKUP_DIR="/root/hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "[1/7] Installing core security packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  nginx libnginx-mod-http-modsecurity modsecurity-crs \
  fail2ban iptables iptables-persistent \
  libpam-google-authenticator auditd audispd-plugins ufw- apparmor-utils

echo "[2/7] Applying Kernel Hardening (Zero-Trust Sysctl)..."
cp -a /etc/sysctl.conf "$BACKUP_DIR/" 2>/dev/null || true
install -m 644 configs/sysctl/99-security.conf /etc/sysctl.d/99-security.conf
sysctl --system

echo "[3/7] Configuring ModSecurity WAF (OWASP CRS) in full blocking mode..."
cp -a /etc/nginx/modsecurity.conf "$BACKUP_DIR/" 2>/dev/null || true
cp -a /etc/nginx/modsecurity_includes.conf "$BACKUP_DIR/" 2>/dev/null || true
sed -i 's/^SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsecurity.conf
sed -i 's|^#\(Include /usr/share/modsecurity-crs/owasp-crs.load\)|\1|' /etc/nginx/modsecurity_includes.conf
install -m 644 configs/nginx/snippets/hardening.conf /etc/nginx/snippets/hardening.conf
nginx -t && systemctl enable --now nginx && systemctl reload nginx

echo "[4/7] Configuring Fail2ban (Zero-Trust DROP & 30-day recidive)..."
cp -a /etc/fail2ban/jail.local "$BACKUP_DIR/" 2>/dev/null || true
install -m 644 configs/fail2ban/filter.d/nginx-modsec.conf /etc/fail2ban/filter.d/nginx-modsec.conf
install -m 644 configs/fail2ban/jail.local /etc/fail2ban/jail.local
fail2ban-client -t && systemctl enable --now fail2ban && systemctl restart fail2ban

echo "[5/7] Enforcing Network Zero-Trust (Default Inbound AND Outbound DROP)..."
systemctl stop fail2ban

# Temporarily set ACCEPT before flushing to prevent SSH lockout mid-script
iptables -P INPUT ACCEPT
iptables -P OUTPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -F
iptables -X
iptables -t nat -F 2>/dev/null || true
iptables -t mangle -F 2>/dev/null || true

# Loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Established & Related
iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Allowed Ingress
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -m conntrack --ctstate NEW -j ACCEPT

# Allowed Egress (Strict Egress Whitelist)
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT      # DNS (UDP)
iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT      # DNS (TCP)
iptables -A OUTPUT -p tcp --dport 80 -j ACCEPT      # HTTP Updates
iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT     # HTTPS Updates
iptables -A OUTPUT -p udp --dport 123 -j ACCEPT     # NTP Time Sync

# Enforce Default DROP AFTER allow rules are loaded
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP

# Strict IPv6 Drop All
ip6tables -F
ip6tables -X
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT DROP

netfilter-persistent save
systemctl start fail2ban

echo "[6/7] Setting up Google Authenticator MFA for user: $SSH_USER..."
echo "Scan the QR code and save your 5 emergency scratch codes offline!"
su - "$SSH_USER" -c "google-authenticator -t -d -f -r 3 -R 30 -w 3"

echo "[7/7] Enforcing PAM + SSH 2FA..."
cp -a /etc/pam.d/sshd "$BACKUP_DIR/pam-sshd.bak"
if ! grep -q "pam_google_authenticator.so" /etc/pam.d/sshd; then
  echo "auth required pam_google_authenticator.so" >> /etc/pam.d/sshd
fi

sed "s/__SSH_USER__/${SSH_USER}/g" configs/ssh/99-hardening-2fa.conf > /etc/ssh/sshd_config.d/99-hardening-2fa.conf
sshd -t && systemctl reload ssh

echo "========================================================================="
echo " ZERO-TRUST FULL ENFORCEMENT COMPLETE! Backups saved to: $BACKUP_DIR"
echo " IMPORTANT: Keep this terminal open and verify SSH login in a new window"
echo " before closing: ssh $SSH_USER@<server-ip> (Key + 2FA Verification Code)"
echo "========================================================================="
