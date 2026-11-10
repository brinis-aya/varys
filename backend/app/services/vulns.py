"""Known-vulnerability matching (offline).

The network scan already records product and version of each service (nmap -sV). This
module compares them with a small built-in list of well-known, high-impact CVEs, plus an
optional custom feed (`<DATA_DIR>/vuln-feed.json`, same format) that an admin can upload.

Important limit, shown in the UI: Linux distributions *backport* security fixes without
changing the upstream version number (e.g. "OpenSSH 8.9p1 Ubuntu 3ubuntu0.10" contains the
fix for CVE-2024-6387). A match is therefore a **possible** vulnerability to confirm with
the package version on the host, not a certainty.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from app.config import get_settings

log = logging.getLogger(__name__)

# Each entry: product substring (case-insensitive, matched on nmap's product field), the
# affected version ranges as [min_inclusive, max_exclusive] ("" = unbounded), CVSS severity.
BUILTIN: list[dict] = [
    {"cve": "CVE-2024-6387", "product": "OpenSSH", "severity": "high", "cvss": 8.1,
     "ranges": [["", "4.4p1"], ["8.5p1", "9.8p1"]],
     "title": "regreSSHion: unauthenticated remote code execution in sshd (signal handler race)",
     "fix": "Upgrade OpenSSH to 9.8p1 or later (or the distribution's patched package)."},
    {"cve": "CVE-2023-38408", "product": "OpenSSH", "severity": "critical", "cvss": 9.8,
     "ranges": [["", "9.3p2"]],
     "title": "Remote code execution through a forwarded ssh-agent (PKCS#11)",
     "fix": "Upgrade OpenSSH to 9.3p2 or later; do not forward ssh-agent to untrusted hosts."},
    {"cve": "CVE-2018-15473", "product": "OpenSSH", "severity": "medium", "cvss": 5.3,
     "ranges": [["", "7.8"]],
     "title": "Username enumeration",
     "fix": "Upgrade OpenSSH to 7.8 or later."},
    {"cve": "CVE-2011-2523", "product": "vsftpd", "severity": "critical", "cvss": 9.8,
     "ranges": [["2.3.4", "2.3.5"]],
     "title": "vsftpd 2.3.4 backdoor (shell on port 6200)",
     "fix": "Reinstall vsftpd from a trusted source (any version other than the backdoored 2.3.4)."},
    {"cve": "CVE-2015-3306", "product": "ProFTPD", "severity": "critical", "cvss": 9.8,
     "ranges": [["1.3.5", "1.3.5.1"]],
     "title": "mod_copy lets unauthenticated users copy files (remote code execution)",
     "fix": "Upgrade ProFTPD to 1.3.5a or later, or disable mod_copy."},
    {"cve": "CVE-2021-41773", "product": "Apache httpd", "severity": "critical", "cvss": 9.8,
     "ranges": [["2.4.49", "2.4.50"]],
     "title": "Path traversal and remote code execution",
     "fix": "Upgrade Apache httpd to 2.4.51 or later."},
    {"cve": "CVE-2021-42013", "product": "Apache httpd", "severity": "critical", "cvss": 9.8,
     "ranges": [["2.4.49", "2.4.51"]],
     "title": "Path traversal and remote code execution (incomplete fix of CVE-2021-41773)",
     "fix": "Upgrade Apache httpd to 2.4.51 or later."},
    {"cve": "CVE-2021-44790", "product": "Apache httpd", "severity": "critical", "cvss": 9.8,
     "ranges": [["", "2.4.52"]],
     "title": "Buffer overflow in mod_lua multipart parser",
     "fix": "Upgrade Apache httpd to 2.4.52 or later."},
    {"cve": "CVE-2021-23017", "product": "nginx", "severity": "high", "cvss": 7.7,
     "ranges": [["0.6.18", "1.20.1"]],
     "title": "Off-by-one in the DNS resolver (memory corruption)",
     "fix": "Upgrade nginx to 1.20.1 / 1.21.0 or later."},
    {"cve": "CVE-2020-1938", "product": "Apache Tomcat", "severity": "critical", "cvss": 9.8,
     "ranges": [["6.0.0", "7.0.100"], ["8.5.0", "8.5.51"], ["9.0.0", "9.0.31"]],
     "title": "Ghostcat: file read/inclusion through the AJP connector",
     "fix": "Upgrade Tomcat (7.0.100 / 8.5.51 / 9.0.31 or later) and disable AJP if unused."},
    {"cve": "CVE-2017-7494", "product": "Samba", "severity": "critical", "cvss": 9.8,
     "ranges": [["3.5.0", "4.4.14"], ["4.5.0", "4.5.10"], ["4.6.0", "4.6.4"]],
     "title": "SambaCry: remote code execution by uploading a shared library",
     "fix": "Upgrade Samba (4.4.14 / 4.5.10 / 4.6.4 or later)."},
    {"cve": "CVE-2019-10149", "product": "Exim", "severity": "critical", "cvss": 9.8,
     "ranges": [["4.87", "4.92"]],
     "title": "Remote command execution in deliver_message()",
     "fix": "Upgrade Exim to 4.92 or later."},
    {"cve": "CVE-2017-7269", "product": "Microsoft IIS", "severity": "critical", "cvss": 9.8,
     "ranges": [["6.0", "6.1"]],
     "title": "Buffer overflow in the IIS 6.0 WebDAV service",
     "fix": "Replace the Windows Server 2003 host; disable WebDAV."},
]

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class VulnMatch:
    cve: str
    severity: str
    cvss: float | None
    title: str
    fix: str
    product: str
    version: str
    port: int | None = None

    def to_dict(self) -> dict:
        return {"cve": self.cve, "severity": self.severity, "cvss": self.cvss, "title": self.title,
                "fix": self.fix, "product": self.product, "version": self.version, "port": self.port,
                "url": f"https://nvd.nist.gov/vuln/detail/{self.cve}"}


def version_key(version: str) -> tuple[int, ...]:
    """'8.9p1 Ubuntu 3ubuntu0.6' -> (8, 9, 1). Only the first word counts (the upstream version)."""
    first = (version or "").strip().split(" ")[0]
    nums = re.findall(r"\d+", first)
    return tuple(int(n) for n in nums[:6])


def _in_range(v: tuple[int, ...], lo: str, hi: str) -> bool:
    if not v:
        return False
    if lo and v < version_key(lo):
        return False
    if hi and v >= version_key(hi):
        return False
    return True


def feed_path() -> Path:
    return get_settings().data_dir / "vuln-feed.json"


def validate_feed(entries: object) -> list[dict]:
    if not isinstance(entries, list):
        raise ValueError("the feed must be a JSON list")
    if len(entries) > 5000:
        raise ValueError("the feed is limited to 5000 entries")
    out = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise ValueError(f"entry {i} is not an object")
        cve, product, ranges = e.get("cve"), e.get("product"), e.get("ranges")
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
            raise ValueError(f"entry {i}: invalid cve id")
        if not isinstance(product, str) or not 2 <= len(product) <= 80:
            raise ValueError(f"entry {i}: product must be a short string")
        if (not isinstance(ranges, list) or not ranges
                or not all(isinstance(r, list) and len(r) == 2 and all(isinstance(x, str) for x in r)
                           for r in ranges)):
            raise ValueError(f"entry {i}: ranges must be a list of [min, max) version pairs")
        sev = e.get("severity", "high")
        if sev not in SEVERITY_RANK:
            raise ValueError(f"entry {i}: severity must be low, medium, high or critical")
        out.append({"cve": cve, "product": product, "ranges": ranges, "severity": sev,
                    "cvss": float(e["cvss"]) if isinstance(e.get("cvss"), (int, float)) else None,
                    "title": str(e.get("title") or cve)[:300], "fix": str(e.get("fix") or "")[:500]})
    return out


def custom_feed() -> list[dict]:
    p = feed_path()
    if not p.exists():
        return []
    try:
        return validate_feed(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        log.warning("custom vulnerability feed ignored: %s", exc)
        return []


def all_entries() -> list[dict]:
    seen = set()
    out = []
    for e in custom_feed() + BUILTIN:  # custom entries win for the same CVE + product
        key = (e["cve"], e["product"].lower())
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


def match_service(product: str | None, version: str | None, port: int | None = None,
                  entries: list[dict] | None = None) -> list[VulnMatch]:
    if not product or not version:
        return []
    v = version_key(version)
    prod = product.lower()
    out = []
    for e in entries if entries is not None else all_entries():
        if e["product"].lower() not in prod:
            continue
        if any(_in_range(v, lo, hi) for lo, hi in e["ranges"]):
            out.append(VulnMatch(e["cve"], e["severity"], e.get("cvss"), e["title"], e.get("fix", ""),
                                 product, version, port))
    return sorted(out, key=lambda m: (-SEVERITY_RANK[m.severity], m.cve))


def match_ports(ports: list[dict], entries: list[dict] | None = None) -> list[VulnMatch]:
    """`ports`: dicts with port / product / version."""
    entries = entries if entries is not None else all_entries()
    out: list[VulnMatch] = []
    for p in ports:
        out.extend(match_service(p.get("product"), p.get("version"), p.get("port"), entries))
    return out
