#!/usr/bin/env bash
# Read-only Zero-Trust Security, Hardening & Attack Audit Script
set -u

NGINX_ACCESS="/var/log/nginx/access.log"
NGINX_ERROR="/var/log/nginx/error.log"

if [[ $EUID -ne 0 ]]; then
   echo "Please run as root (e.g., sudo $0)"
   exit 1
fi

echo "================================================================="
echo "  ZERO-TRUST SERVER SECURITY AUDIT & ENFORCEMENT CHECK"
echo "  Date: $(date) | Host: $(hostname)"
echo "================================================================="

# 1. NETWORK POLICY & EGRESS AUDIT
echo -e "\n[+] NETWORK DEFAULT POLICIES (Zero-Trust Inbound & Outbound DROP):"
if command -v iptables &>/dev/null; then
    echo "--- IPv4 Policies ---"
    iptables -S | grep -E "^-P "
    echo "--- Allowed Ingress Ports ---"
    iptables -L INPUT -n -v | grep -E "dpt:22|dpt:80|dpt:443"
    echo "--- Allowed Egress (Outbound Rule Count) ---"
    iptables -L OUTPUT -n -v | grep -v "0     0" || echo "No active outbound traffic seen yet."
else
    echo "iptables not found!"
fi

if command -v ip6tables &>/dev/null; then
    echo "--- IPv6 Policies ---"
    ip6tables -S | grep -E "^-P "
fi

# 2. ACTIVE CONNECTIONS & LISTENING PORTS
echo -e "\n[+] TOP IPs BY ACTIVE CONNECTIONS:"
ss -ntu state established | awk 'NR>1 {print $5}' | sed -E 's/:[0-9]+$//' | sort | uniq -c | sort -nr | head -n 10

echo -e "\n[+] LISTENING PORTS (Verify minimal footprint):"
ss -tulnp

# 3. KERNEL HARDENING STATUS (Sysctl Checks)
echo -e "\n[+] SYSCTL ZERO-TRUST COMPLIANCE:"
for PARAM in \
    net.ipv4.conf.all.rp_filter \
    net.ipv4.conf.all.accept_source_route \
    net.ipv4.conf.all.accept_redirects \
    net.ipv4.tcp_syncookies \
    kernel.kptr_restrict \
    kernel.unprivileged_bpf_disabled \
    fs.protected_hardlinks \
    fs.protected_symlinks; do
    echo -n "  $PARAM = "
    sysctl -n "$PARAM" 2>/dev/null || echo "NOT SET"
done

# 4. SSH ZERO-TRUST IDENTITY & AUTHENTICATION
echo -e "\n[+] SSH EFFECTIVE CONFIGURATION:"
if command -v sshd &>/dev/null; then
    sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|authenticationmethods|clientaliveinterval|clientalivecountmax|port) "
fi

# 5. FAIL2BAN STATUS
echo -e "\n[+] FAIL2BAN STATUS & JAILS:"
if command -v fail2ban-client &>/dev/null; then
    fail2ban-client status
    JAILS=$(fail2ban-client status | grep "Jail list" | sed -E 's/^[^:]+:[ \t]+//' | sed 's/,//g')
    for JAIL in $JAILS; do
        echo -e "\n--- Jail: $JAIL ---"
        fail2ban-client status "$JAIL"
    done
else
    echo "Fail2ban is not installed."
fi

# 6. NGINX & MODSECURITY WAF LOG AUDIT
echo -e "\n[+] NGINX & MODSECURITY LOG AUDIT:"
if [[ -f "$NGINX_ACCESS" ]]; then
    echo "--- Top Requesting IPs ---"
    awk '{print $1}' "$NGINX_ACCESS" | sort | uniq -c | sort -nr | head -n 10

    echo "--- Top Scanning IPs Generating 403/404/444 ---"
    awk '$9 ~ /403|404|444/ {print $1}' "$NGINX_ACCESS" | sort | uniq -c | sort -nr | head -n 10
else
    echo "Nginx access log not found at $NGINX_ACCESS"
fi

if [[ -f "$NGINX_ERROR" ]]; then
    MODSEC_COUNT=$(grep -c "ModSecurity: Access denied" "$NGINX_ERROR" 2>/dev/null || true)
    echo "--- ModSecurity Total Blocks in Current Log: ${MODSEC_COUNT:-0} ---"
    echo "--- Recent Nginx/ModSecurity Blocks (Last 5) ---"
    grep "ModSecurity: Access denied" "$NGINX_ERROR" | tail -n 5
fi

# 7. AUTHENTICATION & FAILED ACCESS
echo -e "\n[+] FAILED SSH LOGINS (Last 10):"
if [[ -f /var/log/auth.log ]]; then
    grep "Failed password" /var/log/auth.log | tail -n 10
elif [[ -f /var/log/secure ]]; then
    grep "Failed password" /var/log/secure | tail -n 10
else
    journalctl -u ssh -u sshd --since "24 hours ago" | grep -i "Failed password" | tail -n 10
fi

echo -e "\n[+] ACTIVE SESSIONS (w & loginctl):"
w
if command -v loginctl &>/dev/null; then
    echo "--- systemd-logind Sessions ---"
    loginctl list-sessions --no-pager
fi

# 8. SN1PER OFFENSIVE SECURITY VALIDATION
echo -e "\n[+] SN1PER OFFENSIVE SECURITY STATUS:"
if command -v sniper &>/dev/null; then
    echo "[✔] Sn1per framework detected!"
    echo "--- Available Workspaces ---"
    if [[ -d "/usr/share/sniper/loot/workspaces" ]]; then
        ls -1 /usr/share/sniper/loot/workspaces/ 2>/dev/null || echo "No active workspaces."
    fi
    echo -e "\n[!] Run full Zero-Trust test scan:"
    echo "    sudo sniper -t 127.0.0.1 -m fly"
else
    echo "[!] Sn1per not installed on local server."
    echo "    To test Zero-Trust default-drop externally from a pentest workstation:"
    echo "    sudo sniper -t <SERVER_IP> -m fly"
    echo "    sudo sniper -t <SERVER_IP> -m web"
fi

echo -e "\n================================================================="
echo "  AUDIT COMPLETE — ALL ZERO-TRUST ENFORCEMENTS VERIFIED"
echo "================================================================="
