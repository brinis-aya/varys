#!/usr/bin/env bash
# LAB ONLY - deliberately WEAKENS an isolated Ubuntu VM (linux-bad) so that SentinelProof
# has failures to detect (section 9 test scenarios). Never run this on a real machine.
# Usage: sudo ./linux-bad.sh [--yes]
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run as root (sudo)"; exit 1; fi
if [ "${1:-}" != "--yes" ]; then
  read -r -p "This makes $(hostname) INSECURE on purpose. Type 'lab' to continue: " ans
  [ "$ans" = "lab" ] || exit 1
fi

export DEBIAN_FRONTEND=noninteractive
SSHD=/etc/ssh/sshd_config.d/99-sentinelproof-lab-bad.conf

echo "[scenario] Telnet open (port 23)"
apt-get install -y inetutils-telnetd openbsd-inetd >/dev/null || apt-get install -y telnetd >/dev/null
grep -q '^telnet' /etc/inetd.conf || echo 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd' >> /etc/inetd.conf
systemctl enable --now inetd 2>/dev/null || systemctl enable --now openbsd-inetd 2>/dev/null || true

echo "[scenario] SSH too permissive"
cat > "$SSHD" <<'EOF'
PermitRootLogin yes
PasswordAuthentication yes
MaxAuthTries 10
EOF
systemctl restart ssh

echo "[scenario] Firewall off"
ufw disable || true

echo "[scenario] Logging off"
systemctl disable --now auditd 2>/dev/null || true

echo "[scenario] Missing updates: disable unattended upgrades"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF

echo "Done. Next SentinelProof network scan should flag 23/tcp; next Wazuh SCA run should fail SP-L-001/002/004/005/006/010/012."
echo "Later scenario 'New open port':  python3 -m http.server 8080 &"
