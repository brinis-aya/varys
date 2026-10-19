# Wazuh for SentinelProof

SentinelProof does not re-implement server checks: it reads the **SCA (Security
Configuration Assessment)** results that Wazuh agents produce, through the Wazuh server
API (port 55000), and turns each result into a hashed evidence record.

```
 linux-good ─┐                         ┌─────────────────────┐   HTTPS :55000   ┌──────────────┐
 linux-bad  ─┼─ agent (1514/1515) ───▶ │ Wazuh manager + API │ ◀──────────────── │ SentinelProof │
 windows    ─┘                         └─────────────────────┘   (read only)     └──────────────┘
```

## 1. Run the Wazuh manager (lab VM `wazuh-manager`, ~8 GB RAM)

Use the official single-node Docker deployment (check the current version on
https://documentation.wazuh.com/current/deployment-options/docker/):

```bash
# Linux host: the indexer needs a larger mmap count
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf

git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.2   # pick the current 4.x tag
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Dashboard: `https://<wazuh-vm-ip>` (default `admin` / `SecretPassword` - change it).
API: `https://<wazuh-vm-ip>:55000` (default API user `wazuh-wui`; see the compose file).

> Create a dedicated, read-only API user for SentinelProof instead of reusing the admin
> account (Wazuh dashboard → Security → Users / Roles: give it `agents:read` and `sca:read`).

## 2. Enrol the agents

Linux (`linux-good`, `linux-bad`): `lab/install-wazuh-agent-linux.sh <manager-ip>`
Windows (`windows-agent`): `lab\install-wazuh-agent-windows.ps1 -Manager <manager-ip>`

Both must show **active** in the dashboard (Agents page).

## 3. Deploy the SentinelProof policies

Copy the files to the manager's shared folder of the `default` group (with the Docker
deployment, run these inside the `wazuh.manager` container or mount the folder):

```bash
docker cp policies/sentinelproof_linux.yml   single-node-wazuh.manager-1:/var/ossec/etc/shared/default/
docker cp policies/sentinelproof_windows.yml single-node-wazuh.manager-1:/var/ossec/etc/shared/default/
docker cp agent.conf                          single-node-wazuh.manager-1:/var/ossec/etc/shared/default/agent.conf
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/shared/default/sentinelproof_linux.yml /var/ossec/etc/shared/default/sentinelproof_windows.yml /var/ossec/etc/shared/default/agent.conf
```

Policies pushed from the manager may run **command** rules only if each agent allows it.
On every agent add this line, then restart the agent:

- Linux: `/var/ossec/etc/local_internal_options.conf` → `sca.remote_commands=1`
- Windows: `C:\Program Files (x86)\ossec-agent\local_internal_options.conf` → `sca.remote_commands=1`

(The install scripts in `lab/` do this for you.)

The agent receives the policy within a few minutes and runs it at start and every hour.
Check in the Wazuh dashboard → *Configuration Assessment* that
"SentinelProof baseline for Linux/Windows" appears for each agent.

## 4. Connect SentinelProof

In SentinelProof → **Settings → Wazuh API**: URL `https://<wazuh-vm-ip>:55000`, user and
password, untick *Verify TLS* for the lab's self-signed certificate, then **Test
connection**. Then **Scans → Pull Wazuh checks**.

By default only the SentinelProof checks (SP-L-xxx / SP-W-xxx) become evidence. Set
`WAZUH_IMPORT_ALL=true` to also store every check of the default CIS policies.

## Without the lab: mock Wazuh

`docker compose --profile demo up -d` starts `lab/mock-wazuh`, a fake API with three
agents. Configure URL `http://mock-wazuh:55000`, user `wazuh`, password `wazuh`.
Simulate drift: `docker compose exec mock-wazuh python -c "import urllib.request,json;urllib.request.urlopen(urllib.request.Request('http://localhost:55000/mock/set',data=json.dumps({'agent':'001','check':'SP-L-002','result':'failed'}).encode(),headers={'Content-Type':'application/json'}))"`

## Troubleshooting

| Symptom | Where to look |
|---|---|
| Agent "disconnected" | agent: `/var/ossec/logs/ossec.log`; manager: `/var/ossec/logs/ossec.log`; firewall ports 1514/1515 |
| Policy not listed for the agent | agent log lines with `sca`; group of the agent (`/var/ossec/bin/agent_groups -l`); `sca.remote_commands` |
| All command checks "not applicable" | `sca.remote_commands=1` missing on the agent |
| SentinelProof "cannot reach the Wazuh API" | port 55000 reachable from the SentinelProof host; URL scheme `https://` |
| "Wazuh API rejected the credentials" | the API user (not the dashboard user) and its password |
