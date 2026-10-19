#!/usr/bin/env bash
# Install and enrol a Wazuh agent on an Ubuntu/Debian lab VM.
# Usage: sudo ./install-wazuh-agent-linux.sh <manager-ip> [agent-name]
set -euo pipefail

MANAGER="${1:?usage: $0 <manager-ip> [agent-name]}"
NAME="${2:-$(hostname)}"
VERSION="${WAZUH_VERSION:-4.9.2-1}"   # keep in line with the manager version

if [ "$(id -u)" -ne 0 ]; then echo "run as root (sudo)"; exit 1; fi

ARCH=$(dpkg --print-architecture)
PKG="wazuh-agent_${VERSION}_${ARCH}.deb"
curl -fsSLo "/tmp/${PKG}" "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/${PKG}"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" dpkg -i "/tmp/${PKG}"

# Allow the SentinelProof policy (pushed from the manager) to run command checks.
grep -q '^sca.remote_commands=1' /var/ossec/etc/local_internal_options.conf 2>/dev/null \
  || echo 'sca.remote_commands=1' >> /var/ossec/etc/local_internal_options.conf

systemctl daemon-reload
systemctl enable --now wazuh-agent
sleep 3
systemctl --no-pager status wazuh-agent | head -5
echo "Agent '$NAME' enrolled to $MANAGER. It should appear as 'active' in the Wazuh dashboard."
