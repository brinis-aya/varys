# Docker lab - real Wazuh without VirtualBox

For machines that cannot host the five VMs of section 9 (16 GB RAM is not enough for the
Wazuh VM plus a Windows VM). Everything runs in Docker, isolated on `10.66.0.0/24`:

| Machine | IP | What it is |
|---|---|---|
| `wazuh.manager` (+ indexer, dashboard) | 10.66.0.5 | **official** Wazuh 4.14.9 single-node deployment |
| `linux-good` | 10.66.0.11 | Ubuntu 22.04 with systemd, real Wazuh agent, hardened (`agent/role-good.sh`) |
| `linux-bad` | 10.66.0.21 | Ubuntu 22.04 with systemd, real Wazuh agent, weakened (`agent/role-bad.sh`) |
| SentinelProof backend | 10.66.0.x | scans the range with nmap (privileged, ARP) and reads the Wazuh API |

```bash
bash lab/docker-lab/start.sh      # ~10 GB of images the first time, ~6 GB RAM
bash lab/docker-lab/stop.sh       # stop (add --purge to delete lab data)
```

Then in SentinelProof: Settings → Wazuh API `https://10.66.0.5:55000` (Verify TLS off),
SSH allowed hosts `10.66.0.11`, scan `10.66.0.0/24`, Pull Wazuh checks.

## Scenarios (commands)

Run from `lab/docker-lab/`.

| # | Scenario | Command | Then |
|---|---|---|---|
| 3 | SSH password login re-enabled | `docker compose exec linux-good sh -c "echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-oops.conf && systemctl restart ssh && systemctl restart wazuh-agent"` | wait ~70 s, Pull Wazuh checks → SP-L-002 **Pass → Fail** |
| 6 | New open port | `docker compose exec -d linux-bad python3 -m http.server 8080` | Scan network → NET-NEW-PORTS **Pass → Fail** |
| 7 | Fix applied | `docker compose exec linux-good sh -c "rm /etc/ssh/sshd_config.d/00-oops.conf && systemctl restart ssh && systemctl restart wazuh-agent"` | wait ~70 s, Pull → **Fail → Pass** |
| + | Machine switched off | `docker compose stop linux-good` | Scan network → linux-good **Offline**, scan does not crash |

Restarting `wazuh-agent` forces an immediate SCA scan (`scan_on_start`); otherwise the agent
re-checks every hour (`wazuh/agent.conf`).

## Limits compared with real VMs

- **auditd cannot run in a container** (the kernel audit subsystem is not namespaced), so
  SP-L-010 fails on linux-good too. On a real VM it passes after `linux-good.sh`.
- No Windows agent: Windows checks are validated only against the mock. Use a Windows VM
  or PC with `lab/install-wazuh-agent-windows.ps1` to test them.
- The agents are privileged containers (systemd, ufw): acceptable only in this isolated lab.
- The Wazuh credentials are Wazuh's published lab defaults; change them for anything else.

Results of the run on 2026-10-19: [`docs/lab-results.md`](../../docs/lab-results.md).
