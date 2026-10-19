# Test lab (section 9)

Everything is built and demonstrated in an **isolated** lab: no real network is ever
scanned. Two ways to run it:

| | Demo profile (no VMs) | Docker lab | VirtualBox lab (the real thing) |
|---|---|---|---|
| Network targets | 2 containers with fake services | 2 Ubuntu containers with real services | real VMs on `192.168.56.0/24` |
| Server checks | mock Wazuh API, 3 fake agents | **real** Wazuh 4.14.9 + 2 real Linux agents | real Wazuh + Linux and Windows agents |
| Command | `docker compose --profile demo up -d --build` | `bash lab/docker-lab/start.sh` ([details](docker-lab/README.md)) | see below |
| Needs | 2 GB RAM | ~6 GB RAM, ~10 GB disk | ~16 GB RAM for all VMs |
| Good for | development, UI work | validating policies and scenarios on a laptop | final validation, the defense |

## Demo profile

```bash
docker compose --profile demo up -d --build
```
1. Open https://localhost:8443, create the admin, enter range `10.66.0.0/24`.
2. Settings → Wazuh API: URL `http://mock-wazuh:55000`, user `wazuh`, password `wazuh`,
   *Verify TLS* off → **Test connection** → Save.
3. Scans → **Pull Wazuh checks**.
4. Simulate drift (Scenario 3): see `wazuh/README.md` ("Without the lab").

## VirtualBox lab

| VM | Role | Suggested resources |
|---|---|---|
| `wazuh-manager` | Wazuh manager, indexer, dashboard (Docker single-node) | 4 vCPU, 8 GB RAM, 50 GB |
| `linux-good` | Ubuntu Server 22.04, hardened (`linux-good.sh`) | 1 vCPU, 1 GB |
| `linux-bad` | Ubuntu Server 22.04, weakened (`linux-bad.sh`) | 1 vCPU, 1 GB |
| `windows-agent` | Windows 10/11 + Wazuh agent | 2 vCPU, 4 GB |
| `sentinelproof` | this app (or run it on the host) | 2 vCPU, 2 GB |

### Network
1. VirtualBox → *Tools → Network → Host-only Networks* → create `vboxnet0`,
   IPv4 `192.168.56.1/24`, DHCP on (or static addresses below).
2. Every VM: **Adapter 1 = Host-only (vboxnet0)**. Add **Adapter 2 = NAT** only while a VM
   needs internet for installs, then disable it.
3. Suggested static IPs: manager `.5`, linux-good `.10`, linux-bad `.20`,
   windows-agent `.30`, sentinelproof `.40`.
4. Check: every VM can `ping` the others; none can reach the internet when NAT is off.

### Build order
1. Install the VMs, Guest Additions, take a **snapshot "clean"** of each.
2. `wazuh-manager`: follow `wazuh/README.md` §1.
3. `linux-good` / `linux-bad`: `sudo ./install-wazuh-agent-linux.sh 192.168.56.5`
4. `windows-agent`: `.\install-wazuh-agent-windows.ps1 -Manager 192.168.56.5`
5. Deploy the SentinelProof policies (`wazuh/README.md` §3). Both agents **active**.
6. `linux-good`: `sudo ./linux-good.sh` · `linux-bad`: `sudo ./linux-bad.sh`
7. Snapshot "baseline" of every VM.
8. SentinelProof: on the `sentinelproof` VM (Linux) use host networking so ARP works:
   `docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d --build`

### Lab checklist
- [ ] VirtualBox installed, Extension Pack and Guest Additions as needed
- [ ] Snapshot taken of every VM after a clean install
- [ ] Lab network created and all VMs can ping each other
- [ ] Wazuh dashboard reachable and both agents active
- [ ] Lab diagram drawn and saved for the thesis

## Scenarios (each must be detected by the app)

| # | Scenario | How to create it | Expected result in SentinelProof |
|---|---|---|---|
| 1 | Telnet open | `linux-bad.sh` installs telnetd | Network scan: **NET-TELNET fail** (critical) on linux-bad; Wazuh: **SP-L-012 fail** |
| 2 | SSH too permissive | `PermitRootLogin yes`, `PasswordAuthentication yes` | **SP-L-001 / SP-L-002 fail**, observed value shows the rule evaluated |
| 3 | Firewall off | `sudo ufw disable` | **SP-L-005 fail** |
| 4 | Missing updates | old image, `apt-get update` but no upgrade | **SP-L-007 fail** (and SP-L-006 if unattended-upgrades is off) |
| 5 | Logging off | `sudo systemctl stop auditd` | **SP-L-010 fail** |
| 6 | New open port | after a first scan: `python3 -m http.server 8080` on linux-bad | Next scan: **NET-NEW-PORTS Pass → Fail**, observed `new: [8080]`; alert if enabled |
| 7 | Fix applied | `sudo ./linux-good.sh` on linux-bad (or fix one setting) | Re-check: new evidence **Fail → Pass**; the old failure record stays unchanged |
| + | Switched-off VM | power off linux-good during a scan | Scan finishes, device marked **Offline**, no crash |
| + | Tampering | edit a record directly in the database | Evidence → **Verify integrity** reports the record id |

Record a screenshot for each line (thesis chapter "Tests and results").
