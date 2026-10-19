#!/bin/sh
# LAB ONLY - deliberately weakened machine (same scenarios as lab/linux-bad.sh).
set -e
if [ "$1" = "build" ]; then
  apt-get install -y --no-install-recommends inetutils-telnetd openbsd-inetd >/dev/null
  grep -q '^telnet' /etc/inetd.conf || echo 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd' >> /etc/inetd.conf
  cat > /etc/ssh/sshd_config.d/99-sentinelproof-lab-bad.conf <<'EOF'
PermitRootLogin yes
PasswordAuthentication yes
MaxAuthTries 10
EOF
  printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/20auto-upgrades
  systemctl enable openbsd-inetd
  systemctl disable auditd
  # keep the package lists: pending security updates stay visible (no upgrade done)
else
  ufw --force disable >/dev/null || true
fi
