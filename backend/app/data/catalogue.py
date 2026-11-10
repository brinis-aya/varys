"""Catalogue of checks (F3, F5, F21).

Network rules are evaluated by our scanner. Wazuh checks come from the custom SCA
policies in `wazuh/policies/` (check ids SP-L-xxx / SP-W-xxx); each one is mapped to
the closest CIS Benchmark recommendation. Control numbers were checked on 2026-10-19 against
the CIS ids in Wazuh 4.14.9's own policies (cis_ubuntu22-04.yml = Ubuntu 22.04 v2.0.0,
cis_win11_enterprise.yml = Windows 11 Enterprise v3.0.0). Notes:
  * SP-L-002 (SSH password login off) is our lab baseline, not a CIS recommendation.
  * SP-L-006/007 map to 1.2.2.1 (updates installed), a *manual* CIS recommendation.
  * SP-L-012 (telnet server) maps to 2.2.4 (telnet client): v2.0.0 has no telnet-server item.
  * SP-W-006 maps to 18.10.92.2.1 (Configure Automatic Updates), the closest item.
Control numbers move between benchmark versions: re-check them when the benchmark changes.
"""
from __future__ import annotations

import json

from app.data.compliance import FIX_COMMANDS, WAZUH_REMEDIATION

CIS_CONTROLS = "CIS Controls v8"
CIS_UBUNTU = "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0"
CIS_WINDOWS = "CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0"

# ---------------------------------------------------------------------------
# Network risk rules (F3). `ports` = TCP ports that make the rule fail when open.
# ---------------------------------------------------------------------------
NETWORK_RULES: list[dict] = [
    {"check_id": "NET-TELNET", "ports": [23], "severity": "critical",
     "title": "Telnet (23/tcp) is not exposed",
     "rationale": "Telnet sends credentials and sessions in clear text; anyone on the network can read them.",
     "remediation": "Uninstall the telnet server and use SSH instead.",
     "standard_control": "4.8 / 3.10"},
    {"check_id": "NET-FTP", "ports": [21], "severity": "high",
     "title": "FTP (21/tcp) is not exposed",
     "rationale": "FTP transmits credentials in clear text.",
     "remediation": "Replace FTP with SFTP/FTPS or disable the service.",
     "standard_control": "4.8 / 3.10"},
    {"check_id": "NET-RDP", "ports": [3389], "severity": "high",
     "title": "RDP (3389/tcp) is not exposed",
     "rationale": "Exposed RDP is a top ransomware entry point (brute force, BlueKeep-class bugs).",
     "remediation": "Disable RDP or restrict it to a management VLAN/VPN and require NLA.",
     "standard_control": "4.4 / 4.8"},
    {"check_id": "NET-SMB", "ports": [445, 139], "severity": "high",
     "title": "SMB/NetBIOS (445,139/tcp) is not exposed",
     "rationale": "SMB exposure enabled worms such as WannaCry; it should never be reachable broadly.",
     "remediation": "Firewall SMB to the hosts that need file sharing; disable SMBv1.",
     "standard_control": "4.4 / 4.8"},
    {"check_id": "NET-VNC", "ports": [5900, 5901], "severity": "high",
     "title": "VNC (5900/tcp) is not exposed",
     "rationale": "VNC often uses weak or no authentication and no encryption.",
     "remediation": "Disable VNC or tunnel it through SSH/VPN.",
     "standard_control": "4.8"},
    {"check_id": "NET-DOCKER-API", "ports": [2375], "severity": "critical",
     "title": "Unauthenticated Docker API (2375/tcp) is not exposed",
     "rationale": "The plain Docker API gives root on the host to anyone who reaches it.",
     "remediation": "Disable the TCP socket or use TLS client authentication (2376).",
     "standard_control": "4.8"},
    {"check_id": "NET-DATABASE", "ports": [1433, 1521, 3306, 5432, 27017, 6379, 9200, 11211], "severity": "high",
     "title": "Database / cache services are not exposed to the network",
     "rationale": "Databases reachable from the LAN are prime targets for data theft and ransom.",
     "remediation": "Bind databases to localhost or an application network and firewall the port.",
     "standard_control": "4.4 / 12.2"},
    {"check_id": "NET-RPCBIND", "ports": [111, 135], "severity": "medium",
     "title": "RPC endpoint mappers (111,135/tcp) are not exposed",
     "rationale": "RPC services leak information and widen the attack surface.",
     "remediation": "Disable rpcbind/MSRPC exposure where not required.",
     "standard_control": "4.8"},
    {"check_id": "NET-CLEARTEXT-MAIL", "ports": [110, 143], "severity": "medium",
     "title": "Clear-text mail protocols (POP3/IMAP) are not exposed",
     "rationale": "POP3/IMAP without TLS expose mailbox passwords.",
     "remediation": "Use POP3S/IMAPS (995/993) and disable the clear-text ports.",
     "standard_control": "3.10"},
    {"check_id": "NET-HTTP-CLEARTEXT", "ports": [80, 8080], "severity": "low",
     "title": "Web services use HTTPS (no clear-text HTTP)",
     "rationale": "Plain HTTP can be read and modified in transit.",
     "remediation": "Serve over HTTPS and redirect HTTP to HTTPS.",
     "standard_control": "3.10"},
    {"check_id": "NET-SSH-UNEXPECTED", "ports": [22], "severity": "medium",
     "title": "SSH is only open on approved hosts",
     "rationale": "Unexpected SSH services are unmanaged remote access paths.",
     "remediation": "Disable SSH on this host or add it to SSH_ALLOWED_HOSTS if it is approved.",
     "standard_control": "4.8",
     "special": "ssh_allowlist"},
    {"check_id": "NET-NEW-PORTS", "ports": [], "severity": "medium",
     "title": "No new open ports since the previous scan",
     "rationale": "A port that appears between two scans is a configuration drift that needs review.",
     "remediation": "Confirm the new service is expected; otherwise stop it and investigate.",
     "standard_control": "1.1 / 4.8",
     "special": "new_ports"},
    {"check_id": "NET-KNOWN-VULN", "ports": [], "severity": "high",
     "title": "No service runs a version with a known critical vulnerability",
     "rationale": ("A service version listed with a public CVE can be attacked with published exploits. "
                   "Linux distributions backport fixes without changing the version number, so confirm "
                   "a match with the installed package version."),
     "remediation": "Upgrade the product to a fixed version (see the CVE list in the observed value).",
     "standard_control": "7.1 / 7.3",
     "special": "known_vulns"},
]

# ---------------------------------------------------------------------------
# Wazuh SCA checks (F5). ids match wazuh/policies/*.yml
# ---------------------------------------------------------------------------
WAZUH_CHECKS: list[dict] = [
    # Linux
    {"check_id": "SP-L-001", "platform": "linux", "severity": "high", "standard_control": "5.1.20",
     "title": "SSH root login is disabled", "expected_value": "PermitRootLogin no",
     "rationale": "Direct root login removes accountability and is the first target of brute force."},
    {"check_id": "SP-L-002", "platform": "linux", "severity": "high", "standard_control": "lab baseline",
     "title": "SSH password authentication is disabled", "expected_value": "PasswordAuthentication no",
     "rationale": "Key-based authentication defeats password guessing."},
    {"check_id": "SP-L-003", "platform": "linux", "severity": "high", "standard_control": "5.1.19",
     "title": "SSH empty passwords are not permitted", "expected_value": "PermitEmptyPasswords no",
     "rationale": "Accounts without a password must never be reachable over SSH."},
    {"check_id": "SP-L-004", "platform": "linux", "severity": "medium", "standard_control": "5.1.16",
     "title": "SSH MaxAuthTries is 4 or less", "expected_value": "MaxAuthTries <= 4",
     "rationale": "Limits online password guessing per connection."},
    {"check_id": "SP-L-005", "platform": "linux", "severity": "high", "standard_control": "4.1.3",
     "title": "Host firewall (ufw) is active", "expected_value": "ufw status: active",
     "rationale": "A host firewall blocks services that were exposed by mistake."},
    {"check_id": "SP-L-006", "platform": "linux", "severity": "medium", "standard_control": "1.2.2.1",
     "title": "Automatic security updates are enabled", "expected_value": "APT::Periodic::Unattended-Upgrade \"1\"",
     "rationale": "Unpatched software is the most common way in."},
    {"check_id": "SP-L-007", "platform": "linux", "severity": "high", "standard_control": "1.2.2.1",
     "title": "No pending security updates", "expected_value": "0 security updates pending",
     "rationale": "Known vulnerabilities with an available fix must be patched."},
    {"check_id": "SP-L-008", "platform": "linux", "severity": "medium", "standard_control": "5.3.3.2.2",
     "title": "Password minimum length is 14 or more", "expected_value": "minlen >= 14",
     "rationale": "Short passwords are cracked quickly."},
    {"check_id": "SP-L-009", "platform": "linux", "severity": "medium", "standard_control": "5.4.1.1",
     "title": "Password expiration is 365 days or less", "expected_value": "PASS_MAX_DAYS <= 365",
     "rationale": "Limits how long a leaked password stays useful."},
    {"check_id": "SP-L-010", "platform": "linux", "severity": "medium", "standard_control": "6.3.1.2",
     "title": "auditd is installed and running", "expected_value": "auditd active",
     "rationale": "Without audit logs, incidents cannot be investigated."},
    {"check_id": "SP-L-011", "platform": "linux", "severity": "medium", "standard_control": "6.2.1.1.1",
     "title": "System logging (rsyslog/journald) is running", "expected_value": "rsyslog active",
     "rationale": "Logs are the primary evidence during an incident."},
    {"check_id": "SP-L-012", "platform": "linux", "severity": "high", "standard_control": "2.2.4",
     "title": "Telnet server is not installed", "expected_value": "telnetd not installed",
     "rationale": "Telnet is a clear-text remote shell."},
    {"check_id": "SP-L-013", "platform": "linux", "severity": "high", "standard_control": "7.1.5",
     "title": "/etc/shadow is not world-readable", "expected_value": "mode 0640 or stricter",
     "rationale": "Password hashes must only be readable by root/shadow."},
    # Windows
    {"check_id": "SP-W-001", "platform": "windows", "severity": "high", "standard_control": "9.1.1",
     "title": "Windows Firewall: Domain profile is on", "expected_value": "EnableFirewall = 1",
     "rationale": "The host firewall is the last line of defence on the LAN."},
    {"check_id": "SP-W-002", "platform": "windows", "severity": "high", "standard_control": "9.2.1",
     "title": "Windows Firewall: Private profile is on", "expected_value": "EnableFirewall = 1",
     "rationale": "The host firewall is the last line of defence on the LAN."},
    {"check_id": "SP-W-003", "platform": "windows", "severity": "high", "standard_control": "9.3.1",
     "title": "Windows Firewall: Public profile is on", "expected_value": "EnableFirewall = 1",
     "rationale": "The host firewall is the last line of defence on untrusted networks."},
    {"check_id": "SP-W-004", "platform": "windows", "severity": "medium", "standard_control": "1.1.4",
     "title": "Minimum password length is 14 or more", "expected_value": "Minimum password length >= 14",
     "rationale": "Short passwords are cracked quickly."},
    {"check_id": "SP-W-005", "platform": "windows", "severity": "medium", "standard_control": "1.2.2",
     "title": "Account lockout threshold is 1-5 attempts", "expected_value": "Lockout threshold between 1 and 5",
     "rationale": "Stops online password guessing."},
    {"check_id": "SP-W-006", "platform": "windows", "severity": "high", "standard_control": "18.10.92.2.1",
     "title": "Windows Update service is not disabled", "expected_value": "wuauserv Start != 4",
     "rationale": "A disabled update service means no security patches."},
    {"check_id": "SP-W-007", "platform": "windows", "severity": "high", "standard_control": "18.10.56.3.9.4",
     "title": "RDP requires Network Level Authentication", "expected_value": "UserAuthentication = 1",
     "rationale": "NLA blocks unauthenticated access to the RDP stack."},
    {"check_id": "SP-W-008", "platform": "windows", "severity": "high", "standard_control": "18.4.4",
     "title": "SMBv1 server is disabled", "expected_value": "SMB1 = 0",
     "rationale": "SMBv1 is obsolete and was used by WannaCry/NotPetya."},
    {"check_id": "SP-W-009", "platform": "windows", "severity": "medium", "standard_control": "2.3.1.2",
     "title": "Guest account is disabled", "expected_value": "Account active: No",
     "rationale": "The guest account gives anonymous access."},
    {"check_id": "SP-W-010", "platform": "windows", "severity": "high", "standard_control": "18.10.42.10.2",
     "title": "Defender real-time protection is on", "expected_value": "DisableRealtimeMonitoring != 1",
     "rationale": "Real-time protection blocks known malware on execution."},
    {"check_id": "SP-W-011", "platform": "windows", "severity": "medium", "standard_control": "18.10.25.2.2",
     "title": "Security event log is at least 192 MB", "expected_value": "MaxSize >= 201326592 bytes",
     "rationale": "A small log rotates away evidence of attacks quickly."},
]


def catalogue_rows() -> list[dict]:
    """All checks as rows for the `checks` table."""
    rows: list[dict] = []
    for r in NETWORK_RULES:
        rows.append({
            "check_id": r["check_id"], "title": r["title"], "severity": r["severity"],
            "rationale": r["rationale"], "remediation": r["remediation"],
            "description": ("Fails when any of these TCP ports is open: " + ", ".join(map(str, r["ports"])))
            if r["ports"] else None,
            "standard_ref": CIS_CONTROLS, "standard_control": r["standard_control"],
            "source": "network", "platform": "any",
            "expected_value": "closed" if r["ports"] else
            ("no known vulnerable version" if r.get("special") == "known_vulns" else "no new ports"),
            "fix_commands": _fix(r["check_id"]),
        })
    for c in WAZUH_CHECKS:
        rows.append({
            "check_id": c["check_id"], "title": c["title"], "severity": c["severity"],
            "rationale": c["rationale"], "remediation": WAZUH_REMEDIATION.get(c["check_id"]),
            "description": None, "fix_commands": _fix(c["check_id"]),
            "standard_ref": CIS_UBUNTU if c["platform"] == "linux" else CIS_WINDOWS,
            "standard_control": c["standard_control"], "source": "wazuh_sca",
            "platform": c["platform"], "expected_value": c["expected_value"],
        })
    return rows


def _fix(check_id: str) -> str | None:
    cmds = FIX_COMMANDS.get(check_id)
    return json.dumps(cmds, sort_keys=True) if cmds else None
