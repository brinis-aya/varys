"""Fix commands per check and the mapping of checks to compliance frameworks.

The mapping is *indicative*: a passing technical check is evidence towards a control, it
does not make the organisation compliant on its own (most controls also need policies,
procedures and people). Control references were chosen from:
  * ISO/IEC 27001:2022 Annex A (themes 5 and 8),
  * NIS2 Directive (EU) 2022/2555, Article 21(2) points (b), (e), (g), (h), (i),
  * Algerian Law 18-07 on personal data: its security-of-processing obligation, grouped by
    Varys into four technical themes (the law itself does not number such sub-controls).
Re-check the references when a standard is revised.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Fix commands. Keys: platform ("linux" = Debian/Ubuntu, "windows" = elevated PowerShell).
# Network checks get a firewall-level fix for both platforms.
# ---------------------------------------------------------------------------


def _ssh(directive: str) -> str:
    # Drop-in file: Ubuntu's sshd_config includes sshd_config.d/*.conf first, and the first
    # value wins, so this overrides the main file without editing it. `sshd -t` validates
    # the configuration before the restart so a typo cannot lock you out.
    return (f"echo '{directive}' | sudo tee -a /etc/ssh/sshd_config.d/00-varys-hardening.conf\n"
            "sudo sshd -t && sudo systemctl restart ssh")


def _block(port_list: str, name: str) -> dict[str, str]:
    ports = port_list.split(",")
    linux = "\n".join(f"sudo ufw deny {p}/tcp" for p in ports)
    return {
        "linux": linux,
        "windows": (f'New-NetFirewallRule -DisplayName "Varys: block {name}" -Direction Inbound '
                    f"-Protocol TCP -LocalPort {port_list} -Action Block"),
    }


FIX_COMMANDS: dict[str, dict[str, str]] = {
    # network
    "NET-TELNET": {**_block("23", "Telnet"),
                   "linux": "dpkg -l | awk '/^ii +\\S*telnetd/{print $2}' | xargs -r sudo apt-get purge -y\n"
                            "sudo ufw deny 23/tcp"},
    "NET-FTP": {**_block("21", "FTP"),
                "linux": "sudo systemctl disable --now vsftpd proftpd 2>/dev/null\nsudo ufw deny 21/tcp"},
    "NET-RDP": {"windows": ("Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' "
                            "-Name fDenyTSConnections -Value 1\n"
                            "# or keep RDP but only from the admin network:\n"
                            "Set-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress 10.0.10.0/24"),
                "linux": "sudo systemctl disable --now xrdp\nsudo ufw deny 3389/tcp"},
    "NET-SMB": {"windows": ("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n"
                            "Set-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -Enabled False"),
                "linux": "sudo ufw deny 445/tcp\nsudo ufw deny 139/tcp"},
    "NET-VNC": _block("5900,5901", "VNC"),
    "NET-DOCKER-API": {"linux": ("# remove '-H tcp://0.0.0.0:2375' from the docker service / daemon.json, then:\n"
                                 "sudo systemctl daemon-reload && sudo systemctl restart docker\n"
                                 "sudo ufw deny 2375/tcp")},
    "NET-DATABASE": {"linux": ("# bind the database to localhost, e.g. MySQL:\n"
                               "sudo sed -i 's/^bind-address.*/bind-address = 127.0.0.1/' "
                               "/etc/mysql/mysql.conf.d/mysqld.cnf && sudo systemctl restart mysql\n"
                               "sudo ufw deny 3306/tcp"),
                     "windows": _block("1433,3306,5432", "databases")["windows"]},
    "NET-RPCBIND": {"linux": "sudo systemctl disable --now rpcbind rpcbind.socket\nsudo ufw deny 111/tcp",
                    "windows": _block("135", "RPC")["windows"]},
    "NET-CLEARTEXT-MAIL": _block("110,143", "clear-text mail"),
    "NET-HTTP-CLEARTEXT": {"linux": ("# nginx: redirect HTTP to HTTPS\n"
                                     "# server { listen 80; return 301 https://$host$request_uri; }\n"
                                     "sudo nginx -t && sudo systemctl reload nginx")},
    "NET-SSH-UNEXPECTED": {"linux": "sudo systemctl disable --now ssh",
                           "windows": "Stop-Service sshd; Set-Service sshd -StartupType Disabled"},
    "NET-NEW-PORTS": {"linux": "sudo ss -tlnp   # which process listens on the new port?",
                      "windows": "Get-NetTCPConnection -State Listen | Sort-Object LocalPort | "
                                 "Select-Object LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess).Name}}"},
    "NET-KNOWN-VULN": {"linux": "sudo apt-get update && sudo apt-get -y upgrade",
                       "windows": "# install the latest version of the product from its vendor, then re-scan"},
    # Linux (Debian/Ubuntu)
    "SP-L-001": {"linux": _ssh("PermitRootLogin no")},
    "SP-L-002": {"linux": "# first make sure your SSH key login works!\n" + _ssh("PasswordAuthentication no")},
    "SP-L-003": {"linux": _ssh("PermitEmptyPasswords no")},
    "SP-L-004": {"linux": _ssh("MaxAuthTries 4")},
    "SP-L-005": {"linux": "sudo ufw allow OpenSSH\nsudo ufw --force enable"},
    "SP-L-006": {"linux": ("sudo apt-get install -y unattended-upgrades\n"
                           "sudo dpkg-reconfigure -f noninteractive unattended-upgrades")},
    "SP-L-007": {"linux": "sudo apt-get update && sudo apt-get -y upgrade"},
    "SP-L-008": {"linux": ("sudo apt-get install -y libpam-pwquality\n"
                           "sudo sed -i '/^\\s*#\\?\\s*minlen/d' /etc/security/pwquality.conf\n"
                           "echo 'minlen = 14' | sudo tee -a /etc/security/pwquality.conf")},
    "SP-L-009": {"linux": "sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\\t365/' /etc/login.defs"},
    "SP-L-010": {"linux": "sudo apt-get install -y auditd\nsudo systemctl enable --now auditd"},
    "SP-L-011": {"linux": "sudo apt-get install -y rsyslog\nsudo systemctl enable --now rsyslog"},
    "SP-L-012": {"linux": "dpkg -l | awk '/^ii +\\S*telnetd/{print $2}' | xargs -r sudo apt-get purge -y"},
    "SP-L-013": {"linux": "sudo chown root:shadow /etc/shadow\nsudo chmod 640 /etc/shadow"},
    # Windows (elevated PowerShell)
    "SP-W-001": {"windows": "Set-NetFirewallProfile -Profile Domain -Enabled True"},
    "SP-W-002": {"windows": "Set-NetFirewallProfile -Profile Private -Enabled True"},
    "SP-W-003": {"windows": "Set-NetFirewallProfile -Profile Public -Enabled True"},
    "SP-W-004": {"windows": "net accounts /minpwlen:14"},
    "SP-W-005": {"windows": "net accounts /lockoutthreshold:5"},
    "SP-W-006": {"windows": "Set-Service wuauserv -StartupType Manual\nStart-Service wuauserv"},
    "SP-W-007": {"windows": ("Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\"
                             "WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1")},
    "SP-W-008": {"windows": "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"},
    # The built-in guest account always has RID 501; its name depends on the Windows language.
    "SP-W-009": {"windows": "Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser"},
    "SP-W-010": {"windows": "Set-MpPreference -DisableRealtimeMonitoring $false"},
    "SP-W-011": {"windows": "wevtutil sl Security /ms:201326592"},
}

# Plain-language remediation for the Wazuh checks (the network rules carry their own).
WAZUH_REMEDIATION: dict[str, str] = {
    "SP-L-001": "Set PermitRootLogin no in the SSH server configuration and restart SSH.",
    "SP-L-002": "Set up SSH keys for every admin, then set PasswordAuthentication no.",
    "SP-L-003": "Set PermitEmptyPasswords no in the SSH server configuration.",
    "SP-L-004": "Set MaxAuthTries 4 (or less) in the SSH server configuration.",
    "SP-L-005": "Allow the services you need, then enable ufw.",
    "SP-L-006": "Install and enable unattended-upgrades for security updates.",
    "SP-L-007": "Install the pending security updates.",
    "SP-L-008": "Install libpam-pwquality and set minlen = 14 in /etc/security/pwquality.conf.",
    "SP-L-009": "Set PASS_MAX_DAYS 365 (or less) in /etc/login.defs.",
    "SP-L-010": "Install auditd and enable the service.",
    "SP-L-011": "Install rsyslog (or keep journald) and enable the service.",
    "SP-L-012": "Remove every telnet server package.",
    "SP-L-013": "Give /etc/shadow owner root, group shadow and mode 0640.",
    "SP-W-001": "Turn on the Windows Firewall domain profile.",
    "SP-W-002": "Turn on the Windows Firewall private profile.",
    "SP-W-003": "Turn on the Windows Firewall public profile.",
    "SP-W-004": "Set the minimum password length to 14 characters.",
    "SP-W-005": "Set the account lockout threshold to 5 failed attempts or fewer.",
    "SP-W-006": "Set the Windows Update service to Manual or Automatic and start it.",
    "SP-W-007": "Require Network Level Authentication for Remote Desktop.",
    "SP-W-008": "Disable the SMBv1 server protocol.",
    "SP-W-009": "Disable the built-in Guest account.",
    "SP-W-010": "Turn Microsoft Defender real-time protection back on.",
    "SP-W-011": "Set the Security event log maximum size to at least 192 MB.",
}

# ---------------------------------------------------------------------------
# Frameworks
# ---------------------------------------------------------------------------
ISO = "iso27001"
NIS2 = "nis2"
DZ = "dz-18-07"

FRAMEWORKS: dict[str, dict] = {
    ISO: {
        "name": "ISO/IEC 27001:2022",
        "description": "Annex A technological and organisational controls covered by Varys checks.",
        "controls": {
            "A.5.17": "Authentication information",
            "A.8.2": "Privileged access rights",
            "A.8.3": "Information access restriction",
            "A.8.5": "Secure authentication",
            "A.8.7": "Protection against malware",
            "A.8.8": "Management of technical vulnerabilities",
            "A.8.9": "Configuration management",
            "A.8.15": "Logging",
            "A.8.20": "Networks security",
            "A.8.21": "Security of network services",
            "A.8.22": "Segregation of networks",
            "A.8.24": "Use of cryptography",
        },
    },
    NIS2: {
        "name": "NIS2 Article 21(2)",
        "description": "Cybersecurity risk-management measures of Directive (EU) 2022/2555.",
        "controls": {
            "21.2.b": "(b) Incident handling",
            "21.2.e": "(e) Vulnerability handling in maintenance",
            "21.2.g": "(g) Basic cyber hygiene practices",
            "21.2.h": "(h) Cryptography and encryption",
            "21.2.i": "(i) Access control policies",
        },
    },
    DZ: {
        "name": "Algeria Law 18-07",
        "description": ("Technical side of the security-of-processing obligation for personal data "
                        "(themes grouped by Varys)."),
        "controls": {
            "DZ-ACCESS": "Access to systems is restricted",
            "DZ-TRANSIT": "Data is protected in transit",
            "DZ-INTEGRITY": "Systems are patched and protected",
            "DZ-TRACE": "Processing is traceable (logs)",
        },
    },
}

_EXPOSURE = {ISO: ["A.8.20", "A.8.21"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]}

# check_id -> framework -> control ids
CHECK_CONTROLS: dict[str, dict[str, list[str]]] = {
    "NET-TELNET": {ISO: ["A.8.21", "A.8.24"], NIS2: ["21.2.g", "21.2.h"], DZ: ["DZ-TRANSIT"]},
    "NET-FTP": {ISO: ["A.8.21", "A.8.24"], NIS2: ["21.2.g", "21.2.h"], DZ: ["DZ-TRANSIT"]},
    "NET-RDP": {ISO: ["A.8.20", "A.8.22"], NIS2: ["21.2.g", "21.2.i"], DZ: ["DZ-ACCESS"]},
    "NET-SMB": {ISO: ["A.8.20", "A.8.22"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]},
    "NET-VNC": {ISO: ["A.8.21", "A.8.24"], NIS2: ["21.2.g", "21.2.i"], DZ: ["DZ-ACCESS", "DZ-TRANSIT"]},
    "NET-DOCKER-API": {ISO: ["A.8.20", "A.8.3"], NIS2: ["21.2.g", "21.2.i"], DZ: ["DZ-ACCESS"]},
    "NET-DATABASE": {ISO: ["A.8.3", "A.8.22"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "NET-RPCBIND": dict(_EXPOSURE),
    "NET-CLEARTEXT-MAIL": {ISO: ["A.8.24"], NIS2: ["21.2.h"], DZ: ["DZ-TRANSIT"]},
    "NET-HTTP-CLEARTEXT": {ISO: ["A.8.24"], NIS2: ["21.2.h"], DZ: ["DZ-TRANSIT"]},
    "NET-SSH-UNEXPECTED": {ISO: ["A.8.9", "A.8.20"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "NET-NEW-PORTS": {ISO: ["A.8.9"], NIS2: ["21.2.g"], DZ: ["DZ-INTEGRITY"]},
    "NET-KNOWN-VULN": {ISO: ["A.8.8"], NIS2: ["21.2.e"], DZ: ["DZ-INTEGRITY"]},
    "SP-L-001": {ISO: ["A.8.2", "A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-002": {ISO: ["A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-003": {ISO: ["A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-004": {ISO: ["A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-005": {ISO: ["A.8.20"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]},
    "SP-L-006": {ISO: ["A.8.8"], NIS2: ["21.2.e"], DZ: ["DZ-INTEGRITY"]},
    "SP-L-007": {ISO: ["A.8.8"], NIS2: ["21.2.e"], DZ: ["DZ-INTEGRITY"]},
    "SP-L-008": {ISO: ["A.5.17"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-009": {ISO: ["A.5.17"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-L-010": {ISO: ["A.8.15"], NIS2: ["21.2.b"], DZ: ["DZ-TRACE"]},
    "SP-L-011": {ISO: ["A.8.15"], NIS2: ["21.2.b"], DZ: ["DZ-TRACE"]},
    "SP-L-012": {ISO: ["A.8.9", "A.8.24"], NIS2: ["21.2.g", "21.2.h"], DZ: ["DZ-TRANSIT"]},
    "SP-L-013": {ISO: ["A.8.3", "A.8.9"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-W-001": {ISO: ["A.8.20"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]},
    "SP-W-002": {ISO: ["A.8.20"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]},
    "SP-W-003": {ISO: ["A.8.20"], NIS2: ["21.2.g"], DZ: ["DZ-ACCESS"]},
    "SP-W-004": {ISO: ["A.5.17"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-W-005": {ISO: ["A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-W-006": {ISO: ["A.8.8"], NIS2: ["21.2.e"], DZ: ["DZ-INTEGRITY"]},
    "SP-W-007": {ISO: ["A.8.5"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-W-008": {ISO: ["A.8.8", "A.8.9"], NIS2: ["21.2.e", "21.2.g"], DZ: ["DZ-INTEGRITY"]},
    "SP-W-009": {ISO: ["A.8.3", "A.8.9"], NIS2: ["21.2.i"], DZ: ["DZ-ACCESS"]},
    "SP-W-010": {ISO: ["A.8.7"], NIS2: ["21.2.g"], DZ: ["DZ-INTEGRITY"]},
    "SP-W-011": {ISO: ["A.8.15"], NIS2: ["21.2.b"], DZ: ["DZ-TRACE"]},
}


def controls_for(check_id: str) -> dict[str, list[str]]:
    return CHECK_CONTROLS.get(check_id, {})


def _validate() -> None:
    for cid, fw in CHECK_CONTROLS.items():
        for f, ctrls in fw.items():
            for c in ctrls:
                if c not in FRAMEWORKS[f]["controls"]:
                    raise AssertionError(f"{cid}: unknown control {f}/{c}")


_validate()
