"""Network risk rules (F3): classify ports and evaluate the rule set for one device."""
from __future__ import annotations

from dataclasses import dataclass

from app.data.catalogue import NETWORK_RULES

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Port -> (risk level, reason). Used for the port table in the UI and in tests (section 8.2).
PORT_RISK: dict[int, tuple[str, str]] = {}
for _rule in NETWORK_RULES:
    if _rule.get("special"):
        continue  # depends on the host (SSH allow-list), not on the port alone
    for _p in _rule["ports"]:
        PORT_RISK.setdefault(_p, (_rule["severity"], _rule["title"]))
PORT_RISK.setdefault(22, ("low", "SSH: secure if hardened, flagged on unapproved hosts"))
PORT_RISK.setdefault(443, ("info", "HTTPS"))
PORT_RISK.setdefault(53, ("low", "DNS: should only be served by DNS servers"))
PORT_RISK.setdefault(25, ("low", "SMTP: should only be open on mail servers"))
PORT_RISK.setdefault(8443, ("info", "HTTPS (alternate)"))


def classify_port(port: int) -> str:
    """Risk level of one open TCP port: info | low | medium | high | critical."""
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"invalid port: {port!r}")
    return PORT_RISK.get(port, ("info", ""))[0]


def is_risky(port: int) -> bool:
    return SEVERITY_ORDER[classify_port(port)] >= SEVERITY_ORDER["high"]


@dataclass
class RuleResult:
    check_id: str
    result: str  # pass | fail
    observed: str
    expected: str


def _fmt(ports: list[dict]) -> str:
    return ", ".join(
        f"{p['port']}/{p.get('protocol', 'tcp')} {p.get('service') or ''}".strip() for p in ports
    ) or "none"


def evaluate_rules(
    ip: str,
    open_ports: list[dict],
    *,
    previous_ports: set[int] | None,
    ssh_allowed_hosts: set[str],
) -> list[RuleResult]:
    """Evaluate every network rule for one device.

    `open_ports`: dicts with port/protocol/service. `previous_ports`: open ports from the
    previous scan of this device, or None if this is the first scan.
    """
    open_set = {p["port"] for p in open_ports}
    results: list[RuleResult] = []
    for rule in NETWORK_RULES:
        special = rule.get("special")
        if special == "new_ports":
            if previous_ports is None:
                results.append(RuleResult(rule["check_id"], "pass", f"baseline recorded: {_fmt(open_ports)}",
                                          "no new ports"))
            else:
                new = sorted(open_set - previous_ports)
                closed = sorted(previous_ports - open_set)
                observed = f"new: {new or 'none'}; closed since last scan: {closed or 'none'}"
                results.append(RuleResult(rule["check_id"], "fail" if new else "pass", observed, "no new ports"))
            continue
        if special == "known_vulns":
            from app.services.vulns import match_ports
            matches = match_ports(open_ports)
            if matches:
                observed = "; ".join(f"{m.port}/tcp {m.product} {m.version}: {m.cve} ({m.severity})"
                                     for m in matches[:20])
                results.append(RuleResult(rule["check_id"], "fail", observed, "no known vulnerable version"))
            else:
                versions = [p for p in open_ports if p.get("version")]
                results.append(RuleResult(rule["check_id"], "pass",
                                          f"{len(versions)} service version(s) checked, no known CVE match",
                                          "no known vulnerable version"))
            continue
        if special == "ssh_allowlist":
            ssh_open = 22 in open_set
            ok = (not ssh_open) or (ip in ssh_allowed_hosts)
            observed = "22/tcp open" + (" (host approved)" if ssh_open and ok else "") if ssh_open else "22/tcp closed"
            expected = "SSH only on: " + (", ".join(sorted(ssh_allowed_hosts)) or "no host approved")
            results.append(RuleResult(rule["check_id"], "pass" if ok else "fail", observed, expected))
            continue
        hits = [p for p in open_ports if p["port"] in rule["ports"]]
        expected = "closed: " + ", ".join(map(str, rule["ports"]))
        if hits:
            results.append(RuleResult(rule["check_id"], "fail", "open: " + _fmt(hits), expected))
        else:
            results.append(RuleResult(rule["check_id"], "pass", "none of the ports open", expected))
    return results


def device_risk_level(open_ports: list[int]) -> str:
    level = "info"
    for p in open_ports:
        lvl = classify_port(p)
        if SEVERITY_ORDER[lvl] > SEVERITY_ORDER[level]:
            level = lvl
    return level


def guess_device_type(open_ports: set[int], os_name: str | None, vendor: str | None) -> str:
    text = f"{os_name or ''} {vendor or ''}".lower()
    if any(k in text for k in ("cisco", "juniper", "mikrotik", "router", "switch", "ubiquiti", "routeros")):
        return "network"
    if open_ports & {3389, 135, 445} and "windows" in text and not open_ports & {1433, 389, 88}:
        return "workstation"
    if open_ports & {22, 80, 443, 25, 53, 3306, 5432, 1433, 389, 88, 8080}:
        return "server"
    if "windows" in text:
        return "workstation"
    return "unknown"
