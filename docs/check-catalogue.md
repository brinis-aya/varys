# Check catalogue (F3, F5, F21)

MVP checklist: rule id, title, why it matters, how it is checked. Generated from
`backend/app/data/catalogue.py`. CIS numbers verified on 2026-10-19 against the CIS ids in
Wazuh 4.14.9's official policies (Ubuntu 22.04 v2.0.0, Windows 11 Enterprise v3.0.0).

Notes: SP-L-002 is a lab baseline (not a CIS item); SP-L-006/007 map to the manual item 1.2.2.1;
SP-L-012 maps to 2.2.4 (telnet client), v2.0.0 having no telnet-server item; SP-W-006 maps to the
closest item, 18.10.92.2.1 (Configure Automatic Updates).

## Network rules - evaluated by the SentinelProof scanner (CIS Controls v8)

| ID | Fails when | Severity | Control | Why it matters |
|---|---|---|---|---|
| NET-TELNET | open TCP 23 | critical | 4.8 / 3.10 | Telnet sends credentials and sessions in clear text; anyone on the network can read them. |
| NET-FTP | open TCP 21 | high | 4.8 / 3.10 | FTP transmits credentials in clear text. |
| NET-RDP | open TCP 3389 | high | 4.4 / 4.8 | Exposed RDP is a top ransomware entry point (brute force, BlueKeep-class bugs). |
| NET-SMB | open TCP 445, 139 | high | 4.4 / 4.8 | SMB exposure enabled worms such as WannaCry; it should never be reachable broadly. |
| NET-VNC | open TCP 5900, 5901 | high | 4.8 | VNC often uses weak or no authentication and no encryption. |
| NET-DOCKER-API | open TCP 2375 | critical | 4.8 | The plain Docker API gives root on the host to anyone who reaches it. |
| NET-DATABASE | open TCP 1433, 1521, 3306, 5432, 27017, 6379, 9200, 11211 | high | 4.4 / 12.2 | Databases reachable from the LAN are prime targets for data theft and ransom. |
| NET-RPCBIND | open TCP 111, 135 | medium | 4.8 | RPC services leak information and widen the attack surface. |
| NET-CLEARTEXT-MAIL | open TCP 110, 143 | medium | 3.10 | POP3/IMAP without TLS expose mailbox passwords. |
| NET-HTTP-CLEARTEXT | open TCP 80, 8080 | low | 3.10 | Plain HTTP can be read and modified in transit. |
| NET-SSH-UNEXPECTED | 22/tcp open on a host not in the SSH allow-list | medium | 4.8 | Unexpected SSH services are unmanaged remote access paths. |
| NET-NEW-PORTS | a port is open that was closed at the previous scan | medium | 1.1 / 4.8 | A port that appears between two scans is a configuration drift that needs review. |

## Linux servers - Wazuh SCA (CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0)

| ID | Check | Expected | Severity | CIS | Why it matters |
|---|---|---|---|---|---|
| SP-L-001 | SSH root login is disabled | `PermitRootLogin no` | high | 5.1.20 | Direct root login removes accountability and is the first target of brute force. |
| SP-L-002 | SSH password authentication is disabled | `PasswordAuthentication no` | high | lab baseline | Key-based authentication defeats password guessing. |
| SP-L-003 | SSH empty passwords are not permitted | `PermitEmptyPasswords no` | high | 5.1.19 | Accounts without a password must never be reachable over SSH. |
| SP-L-004 | SSH MaxAuthTries is 4 or less | `MaxAuthTries <= 4` | medium | 5.1.16 | Limits online password guessing per connection. |
| SP-L-005 | Host firewall (ufw) is active | `ufw status: active` | high | 4.1.3 | A host firewall blocks services that were exposed by mistake. |
| SP-L-006 | Automatic security updates are enabled | `APT::Periodic::Unattended-Upgrade "1"` | medium | 1.2.2.1 | Unpatched software is the most common way in. |
| SP-L-007 | No pending security updates | `0 security updates pending` | high | 1.2.2.1 | Known vulnerabilities with an available fix must be patched. |
| SP-L-008 | Password minimum length is 14 or more | `minlen >= 14` | medium | 5.3.3.2.2 | Short passwords are cracked quickly. |
| SP-L-009 | Password expiration is 365 days or less | `PASS_MAX_DAYS <= 365` | medium | 5.4.1.1 | Limits how long a leaked password stays useful. |
| SP-L-010 | auditd is installed and running | `auditd active` | medium | 6.3.1.2 | Without audit logs, incidents cannot be investigated. |
| SP-L-011 | System logging (rsyslog/journald) is running | `rsyslog active` | medium | 6.2.1.1.1 | Logs are the primary evidence during an incident. |
| SP-L-012 | Telnet server is not installed | `telnetd not installed` | high | 2.2.4 | Telnet is a clear-text remote shell. |
| SP-L-013 | /etc/shadow is not world-readable | `mode 0640 or stricter` | high | 7.1.5 | Password hashes must only be readable by root/shadow. |

## Windows machines - Wazuh SCA (CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0)

| ID | Check | Expected | Severity | CIS | Why it matters |
|---|---|---|---|---|---|
| SP-W-001 | Windows Firewall: Domain profile is on | `EnableFirewall = 1` | high | 9.1.1 | The host firewall is the last line of defence on the LAN. |
| SP-W-002 | Windows Firewall: Private profile is on | `EnableFirewall = 1` | high | 9.2.1 | The host firewall is the last line of defence on the LAN. |
| SP-W-003 | Windows Firewall: Public profile is on | `EnableFirewall = 1` | high | 9.3.1 | The host firewall is the last line of defence on untrusted networks. |
| SP-W-004 | Minimum password length is 14 or more | `Minimum password length >= 14` | medium | 1.1.4 | Short passwords are cracked quickly. |
| SP-W-005 | Account lockout threshold is 1-5 attempts | `Lockout threshold between 1 and 5` | medium | 1.2.2 | Stops online password guessing. |
| SP-W-006 | Windows Update service is not disabled | `wuauserv Start != 4` | high | 18.10.92.2.1 | A disabled update service means no security patches. |
| SP-W-007 | RDP requires Network Level Authentication | `UserAuthentication = 1` | high | 18.10.56.3.9.4 | NLA blocks unauthenticated access to the RDP stack. |
| SP-W-008 | SMBv1 server is disabled | `SMB1 = 0` | high | 18.4.4 | SMBv1 is obsolete and was used by WannaCry/NotPetya. |
| SP-W-009 | Guest account is disabled | `Account active: No` | medium | 2.3.1.2 | The guest account gives anonymous access. |
| SP-W-010 | Defender real-time protection is on | `DisableRealtimeMonitoring != 1` | high | 18.10.42.10.2 | Real-time protection blocks known malware on execution. |
| SP-W-011 | Security event log is at least 192 MB | `MaxSize >= 201326592 bytes` | medium | 18.10.25.2.2 | A small log rotates away evidence of attacks quickly. |

How Wazuh checks each rule: see the `rules:` of each check in `wazuh/policies/`.
