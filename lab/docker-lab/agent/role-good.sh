#!/bin/sh
# Hardened lab machine (same settings as lab/linux-good.sh).
set -e
if [ "$1" = "build" ]; then
  cat > /etc/ssh/sshd_config.d/10-sentinelproof-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 4
EOF
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
  sed -i 's/^#\?\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf
  sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs
  chown root:shadow /etc/shadow && chmod 640 /etc/shadow
  apt-get upgrade -y >/dev/null
  systemctl enable auditd
else
  ufw allow 22/tcp >/dev/null && ufw allow 443/tcp >/dev/null && ufw --force enable
  # a harmless HTTPS-port listener so the network scan sees a "web server"
  (python3 -c "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',443));s.listen()
while True: s.accept()[0].close()" &)
fi
