#!/usr/bin/env bash
# Hardens a lab Ubuntu VM (linux-good) so that it passes the SentinelProof check set.
# Also usable as "Fix applied" for the linux-bad scenarios.
# Usage: sudo ./linux-good.sh   (make sure you have an SSH key installed first!)
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run as root (sudo)"; exit 1; fi
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y ufw auditd rsyslog unattended-upgrades libpam-pwquality >/dev/null
apt-get purge -y telnetd inetutils-telnetd telnetd-ssl >/dev/null 2>&1 || true
rm -f /etc/ssh/sshd_config.d/99-sentinelproof-lab-bad.conf

cat > /etc/ssh/sshd_config.d/10-sentinelproof-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 4
EOF
systemctl restart ssh

ufw allow OpenSSH
ufw allow 443/tcp
ufw --force enable

systemctl enable --now auditd rsyslog

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

sed -i 's/^#\?\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf
grep -q '^minlen' /etc/security/pwquality.conf || echo 'minlen = 14' >> /etc/security/pwquality.conf
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs

chown root:shadow /etc/shadow && chmod 640 /etc/shadow
apt-get upgrade -y >/dev/null

echo "Hardening applied. Re-run the checks in SentinelProof: failures should turn into 'Fail -> Pass' evidence."
