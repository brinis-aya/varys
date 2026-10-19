#!/usr/bin/env bash
# Start the Docker lab: real Wazuh manager + two Ubuntu "VMs" with real Wazuh agents,
# all on SentinelProof's isolated lab network 10.66.0.0/24.
#   linux-good 10.66.0.11 (hardened)   linux-bad 10.66.0.21 (weakened)   manager 10.66.0.5
# Needs ~6 GB RAM for Docker and ~10 GB disk. Run from the repository root:
#   bash lab/docker-lab/start.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite container paths

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WAZUH_TAG="${WAZUH_TAG:-v4.14.9}"
WAZUH_DIR="${WAZUH_DIR:-$HOME/sp-lab/wazuh-docker}"
MANAGER=single-node-wazuh.manager-1

echo "1/5 SentinelProof stack (creates the lab network)"
(cd "$ROOT" && docker compose up -d)

echo "2/5 Wazuh single-node $WAZUH_TAG"
if [ ! -d "$WAZUH_DIR" ]; then
  git clone -q --depth 1 -b "$WAZUH_TAG" https://github.com/wazuh/wazuh-docker.git "$WAZUH_DIR"
fi
# The indexer needs a larger mmap count (Docker Desktop: inside the docker-desktop WSL distro)
if command -v wsl >/dev/null 2>&1; then
  wsl -d docker-desktop sysctl -w vm.max_map_count=262144 >/dev/null
else
  sudo sysctl -w vm.max_map_count=262144 >/dev/null
fi
cd "$WAZUH_DIR/single-node"
[ -f config/wazuh_indexer_ssl_certs/root-ca.pem ] || docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
until curl -sk -o /dev/null -w '%{http_code}' https://localhost:55000/ | grep -q 401; do sleep 5; done

echo "3/5 Manager on the lab network as 10.66.0.5"
docker network connect --ip 10.66.0.5 sentinelproof_labnet "$MANAGER" 2>/dev/null || true

echo "4/5 Deploy the SentinelProof SCA policies"
for f in "$ROOT/wazuh/policies/sentinelproof_linux.yml" "$ROOT/wazuh/policies/sentinelproof_windows.yml"; do
  docker cp "$f" "$MANAGER:/var/ossec/etc/shared/default/"
done
docker cp "$ROOT/wazuh/agent.conf" "$MANAGER:/var/ossec/etc/shared/default/agent.conf"
docker exec "$MANAGER" sh -c 'chown wazuh:wazuh /var/ossec/etc/shared/default/*'

echo "5/5 Agents"
(cd "$ROOT/lab/docker-lab" && docker compose up -d --build)

cat <<EOF

Lab is starting. Within ~2 minutes both agents report SCA results.
  Wazuh dashboard : https://localhost        (admin / SecretPassword - Wazuh's public lab default)
  SentinelProof   : https://localhost:8443
  In SentinelProof Settings -> Wazuh API: URL https://10.66.0.5:55000, user wazuh-wui,
  password from $WAZUH_DIR/single-node/docker-compose.yml (API_PASSWORD), Verify TLS off.
  Scan range: 10.66.0.0/24. Scenarios: lab/docker-lab/README.md
Stop everything: bash lab/docker-lab/stop.sh
EOF
