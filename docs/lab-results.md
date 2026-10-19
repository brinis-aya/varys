# Lab results - 2026-10-19

Environment: Docker lab (`lab/docker-lab`): official Wazuh 4.14.9 single-node manager,
two Ubuntu 22.04 agents (real `wazuh-agent 4.14.9-1`), SentinelProof 1.0.0 in Docker,
nmap privileged (ARP) scanning `10.66.0.0/24`. Windows 11 host, Docker Desktop 29.8.

## 1. SentinelProof SCA policy on a real Wazuh

Policy loaded by both agents without errors. Results reported by the Wazuh API:

| Check | linux-good (hardened) | linux-bad (weakened) | Expected |
|---|---|---|---|
| SP-L-001 SSH root login disabled | pass | **fail** | ✔ |
| SP-L-002 SSH password auth disabled | pass | **fail** | ✔ |
| SP-L-003 SSH empty passwords | pass | pass | ✔ (not weakened) |
| SP-L-004 SSH MaxAuthTries ≤ 4 | pass | **fail** | ✔ |
| SP-L-005 ufw active | pass | **fail** | ✔ |
| SP-L-006 automatic updates | pass | **fail** | ✔ |
| SP-L-007 no pending security updates | pass | **fail** | ✔ (after fix, see below) |
| SP-L-008 password min length ≥ 14 | pass | **fail** | ✔ |
| SP-L-009 password expiry ≤ 365 days | pass | **fail** | ✔ (after fix, see below) |
| SP-L-010 auditd active | fail | **fail** | ⚠ container limit: auditd cannot run in Docker |
| SP-L-011 logging active | pass | pass | ✔ |
| SP-L-012 telnet server not installed | pass | **fail** | ✔ |
| SP-L-013 /etc/shadow not world-readable | pass | pass | ✔ |

**Bugs found and fixed by the lab** (Wazuh's OS_Regex dialect differs from usual regex):
- SP-L-007 used `.*` (not supported: OS_Regex needs `\.*`), so it never matched →
  rewritten as `r:^Inst && r:-security`.
- SP-L-009 used `\s+` between `PASS_MAX_DAYS` and the value, but `/etc/login.defs` uses a
  tab, which `\s` does not match → `\s*\t*`.

## 2. Scenarios (section 9)

| # | Scenario | Result in SentinelProof | |
|---|---|---|---|
| 1 | Telnet open on linux-bad | NET-TELNET **fail** (critical) + SP-L-012 **fail** | ✔ |
| 2 | SSH too permissive | SP-L-001, SP-L-002, SP-L-004 **fail** | ✔ |
| 3 | Firewall off | SP-L-005 **fail** | ✔ |
| 4 | Missing updates | SP-L-006, SP-L-007 **fail** | ✔ |
| 5 | Logging off (auditd) | SP-L-010 **fail** | ✔ (also fails on good, see limit) |
| 6 | New port 8080 after first scan | NET-NEW-PORTS **Pass → Fail**, observed `new: [8080]`; NET-HTTP-CLEARTEXT Pass → Fail | ✔ |
| 7 | Fix applied | SP-L-002 **Fail → Pass**, new evidence, old record unchanged | ✔ |
| Guide scenario 3 | SSH password login re-enabled on linux-good | SP-L-002 **Pass → Fail**, `previous_result: pass`, 1 regression | ✔ |
| + | Machine switched off during scan | scan finished, linux-good **Offline** | ✔ (after fix, see below) |
| + | Evidence chain | `/api/evidence/verify` valid; DELETE → 405 | ✔ |

Also found and fixed:
- A device that is a Wazuh agent was never marked offline by the network scan → fixed,
  regression test `test_switched_off_agent_marked_down`.
- `inetutils-telnetd` did not register itself in `/etc/inetd.conf` during an image build
  → lab scripts now add the line.

## 3. Other verifications

| Item | Result |
|---|---|
| Automated tests, SQLite | 72 passed |
| Automated tests, PostgreSQL 16 | 71 passed (before the new test), including DB triggers refusing UPDATE/DELETE |
| E-mail alert through a real SMTP server (Mailpit) | delivered, subject "[SentinelProof] 1 check changed from PASS to FAIL" |
| CIS control numbers | checked against Wazuh 4.14.9 `cis_ubuntu22-04.yml` (v2.0.0) and `cis_win11_enterprise.yml` (v3.0.0); 19 ids corrected |

## Not covered

- Windows agent on real Windows (validated against the mock only).
- Telegram alerts (needs your bot token) and the AI report with a real API key.
- The VirtualBox lab itself (this PC cannot host it); repeat this table there for the thesis.
