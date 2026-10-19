# Defense demo script (≈ 8 minutes)

Preparation (day before): restore the lab snapshots "baseline", `docker compose down -v`
on the SentinelProof VM for a fresh install, record the backup video of this exact script.

| # | Action | Say | Expected on screen |
|---|---|---|---|
| 1 | `docker compose up -d` | "One command installs the whole product on the client's machine; we never access their systems." | containers up |
| 2 | Open https://<host>:8443 | "First run: no account exists, so it asks for the admin." | Create admin screen |
| 3 | Create admin, enter `192.168.56.0/24`, start scan | "Scans only private ranges we are authorised to scan." | Scans page: running |
| 4 | Wait ~1 min, open Dashboard | "Network: linux-bad exposes Telnet, critical." | devices count, NET-TELNET in urgent failures |
| 5 | Scans → Pull Wazuh checks | "Server checks come from Wazuh SCA: we reuse a proven engine instead of rewriting checks." | SP-L-001/002 fail on linux-bad, Windows results |
| 6 | Click a failure → evidence record | "Every check leaves one record: what, where, result, when, raw output, SHA-256 hash, previous hash." | Hash verified ✔ |
| 7 | Terminal: `curl -X DELETE …/api/evidence/ev_000001` | "Evidence cannot be modified or deleted." | 405 |
| 8 | On linux-good: `echo 'PasswordAuthentication yes' \| sudo tee /etc/ssh/sshd_config.d/00-oops.conf; sudo systemctl restart ssh`; wait for the agent scan; Pull Wazuh checks | "Scenario 3: a setting drifts." | Dashboard: *Pass → Fail*; Telegram alert on the phone |
| 9 | Evidence → filter last 30 days → Export PDF | "The auditor gets this instead of screenshots." | PDF with chain verified |
| 10 | Reports → Generate | "A plain-language summary for the manager; only titles and results leave the server." | Markdown report |
| 11 | Network map | live map coloured by exposure | |

Plan B: if the lab fails live, switch to the recorded video; if only Wazuh fails, use
`--profile demo` (mock Wazuh) and say so explicitly.

## Likely questions

1. *Why Wazuh instead of writing your own checks?* — mature, open source, CIS policies, agent model; we add what it lacks: network view, evidence integrity, audit export.
2. *How can't evidence be forged?* — API without update/delete, ORM guard, DB triggers, per-record SHA-256, hash chain; limitation: full DB+app access can rebuild the chain → publish/anchor the head hash (future work).
3. *False positives?* — every record shows observed vs expected and raw output; SSH allow-list; checks are few and verified by hand on the VMs.
4. *How does it earn money?* — free self-hosted core; subscription for alerts/AI/report templates/support; one-time licence for MSPs.
5. *Why is it safe to run a scanner?* — private ranges only by default, size limit, validated arguments, least-privilege container.
6. *What happens when a device is off?* — host timeouts; device marked offline; scan never crashes (test).
7. *Why SQLite?* — zero-admin for small clients; PostgreSQL by changing one setting.
8. *What does the AI see?* — titles, results, severities, device names; never IPs, raw output or secrets; payload stored with the report.
