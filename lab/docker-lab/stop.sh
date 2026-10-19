#!/usr/bin/env bash
# Stop the Docker lab (keeps the data). Add --purge to also delete agents' and Wazuh's data.
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WAZUH_DIR="${WAZUH_DIR:-$HOME/sp-lab/wazuh-docker}"
PURGE=""; [ "${1:-}" = "--purge" ] && PURGE="-v"
(cd "$ROOT/lab/docker-lab" && docker compose down $PURGE)
docker network disconnect sentinelproof_labnet single-node-wazuh.manager-1 2>/dev/null || true
(cd "$WAZUH_DIR/single-node" && docker compose down $PURGE)
echo "Lab stopped. SentinelProof itself is still running (docker compose down in the repo root to stop it)."
