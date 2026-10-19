"""Mock of the Wazuh server API (only the endpoints SentinelProof uses), for development,
automated tests and the `demo` compose profile. NOT a security tool: it returns canned
SCA results for three fake agents. Change a result with POST /mock/set to simulate drift.

Credentials: wazuh / wazuh  (URL inside compose: http://mock-wazuh:55000)
"""
from __future__ import annotations

import copy
import secrets
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

app = FastAPI(title="Mock Wazuh API (SentinelProof demo)")
basic = HTTPBasic()
TOKENS: set[str] = set()

LINUX_CHECKS = [
    ("SP-L-001", "5.1.20", "Ensure SSH root login is disabled", "c:sshd -T -> r:^permitrootlogin\\s+no"),
    ("SP-L-002", "lab baseline", "Ensure SSH password authentication is disabled", "c:sshd -T -> r:^passwordauthentication\\s+no"),
    ("SP-L-003", "5.1.19", "Ensure SSH PermitEmptyPasswords is disabled", "c:sshd -T -> r:^permitemptypasswords\\s+no"),
    ("SP-L-004", "5.1.16", "Ensure SSH MaxAuthTries is set to 4 or less", "c:sshd -T -> n:^maxauthtries\\s+(\\d+) compare <= 4"),
    ("SP-L-005", "4.1.3", "Ensure ufw service is enabled", "c:ufw status -> r:^Status:\\s+active"),
    ("SP-L-006", "1.2.2.1", "Ensure automatic security updates are enabled", "f:/etc/apt/apt.conf.d/20auto-upgrades -> r:Unattended-Upgrade \"1\""),
    ("SP-L-007", "1.2.2.1", "Ensure no security updates are pending", "c:apt-get -s upgrade -> r:^Inst.+security"),
    ("SP-L-008", "5.3.3.2.2", "Ensure password minimum length is 14 or more", "f:/etc/security/pwquality.conf -> n:^minlen\\s*=\\s*(\\d+) compare >= 14"),
    ("SP-L-009", "5.4.1.1", "Ensure password expiration is 365 days or less", "f:/etc/login.defs -> n:^PASS_MAX_DAYS\\s+(\\d+) compare <= 365"),
    ("SP-L-010", "6.3.1.2", "Ensure auditd service is enabled and active", "c:systemctl is-active auditd -> r:^active$"),
    ("SP-L-011", "6.2.1.1.1", "Ensure system logging is active", "c:systemctl is-active rsyslog -> r:^active$"),
    ("SP-L-012", "2.2.4", "Ensure telnet server is not installed", "c:dpkg -l -> r:^ii\\s+\\S*telnetd"),
    ("SP-L-013", "7.1.5", "Ensure permissions on /etc/shadow are configured", "c:stat -c %a /etc/shadow -> r:0$"),
]
WINDOWS_CHECKS = [
    ("SP-W-001", "9.1.1", "Windows Firewall: Domain: Firewall state is On", "r:HKLM\\...\\DomainProfile -> EnableFirewall -> 1"),
    ("SP-W-002", "9.2.1", "Windows Firewall: Private: Firewall state is On", "r:HKLM\\...\\StandardProfile -> EnableFirewall -> 1"),
    ("SP-W-003", "9.3.1", "Windows Firewall: Public: Firewall state is On", "r:HKLM\\...\\PublicProfile -> EnableFirewall -> 1"),
    ("SP-W-004", "1.1.4", "Minimum password length is 14 or more", "c:net accounts -> n:Minimum password length:\\s+(\\d+) compare >= 14"),
    ("SP-W-005", "1.2.2", "Account lockout threshold is 1-5", "c:net accounts -> n:Lockout threshold:\\s+(\\d+) compare <= 5"),
    ("SP-W-006", "18.10.92.2.1", "Windows Update service is not disabled", "r:HKLM\\...\\wuauserv -> Start -> 4"),
    ("SP-W-007", "18.10.56.3.9.4", "RDP requires Network Level Authentication", "r:HKLM\\...\\RDP-Tcp -> UserAuthentication -> 1"),
    ("SP-W-008", "18.4.4", "SMBv1 server is disabled", "r:HKLM\\...\\LanmanServer\\Parameters -> SMB1 -> 0"),
    ("SP-W-009", "2.3.1.2", "Guest account status is Disabled", "c:net user guest -> r:Account active\\s+No"),
    ("SP-W-010", "18.10.42.10.2", "Defender real-time protection is on", "r:HKLM\\...\\Real-Time Protection -> DisableRealtimeMonitoring -> 1"),
    ("SP-W-011", "18.10.25.2.2", "Security event log maximum size is 196,608 KB or more", "r:HKLM\\...\\EventLog\\Security -> MaxSize"),
]

AGENTS = [
    {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active",
     "os": {"name": "Amazon Linux", "version": "2", "platform": "amzn"}},
    {"id": "001", "name": "linux-good", "ip": "10.66.0.10", "status": "active",
     "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"}},
    {"id": "002", "name": "linux-bad", "ip": "10.66.0.20", "status": "active",
     "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"}},
    {"id": "003", "name": "windows-agent", "ip": "10.66.0.30", "status": "active",
     "os": {"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "platform": "windows"}},
]

INITIAL_FAILS = {
    "001": set(),
    "002": {"SP-L-001", "SP-L-002", "SP-L-004", "SP-L-005", "SP-L-006", "SP-L-007", "SP-L-010", "SP-L-012"},
    "003": {"SP-W-004", "SP-W-005", "SP-W-008", "SP-W-011"},
}


def _initial_state() -> dict[str, dict[str, str]]:
    state: dict[str, dict[str, str]] = {}
    for agent_id, fails in INITIAL_FAILS.items():
        checks = WINDOWS_CHECKS if agent_id == "003" else LINUX_CHECKS
        state[agent_id] = {c[0]: ("failed" if c[0] in fails else "passed") for c in checks}
    return state


STATE = _initial_state()


def _items(items: list) -> dict:
    return {"data": {"affected_items": items, "total_affected_items": len(items), "total_failed_items": 0,
                     "failed_items": []}, "message": "ok", "error": 0}


def require_token(authorization: str = Header(default="")) -> None:
    if not authorization.startswith("Bearer ") or authorization[7:] not in TOKENS:
        raise HTTPException(status_code=401, detail="Invalid token")


@app.post("/security/user/authenticate")
@app.get("/security/user/authenticate")
def authenticate(creds: HTTPBasicCredentials = Depends(basic)):
    ok = secrets.compare_digest(creds.username, "wazuh") and secrets.compare_digest(creds.password, "wazuh")
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = secrets.token_urlsafe(32)
    TOKENS.add(token)
    return {"data": {"token": token}, "error": 0}


@app.get("/", dependencies=[Depends(require_token)])
def info():
    return {"data": {"title": "Wazuh API REST (mock)", "api_version": "4.9.0"}, "error": 0}


@app.get("/agents", dependencies=[Depends(require_token)])
def agents(limit: int = 500, offset: int = 0):
    return _items(copy.deepcopy(AGENTS)[offset:offset + limit])


def _policy(agent_id: str) -> dict:
    windows = agent_id == "003"
    results = STATE.get(agent_id, {})
    passed = sum(1 for r in results.values() if r == "passed")
    failed = sum(1 for r in results.values() if r == "failed")
    return {
        "policy_id": "sentinelproof_windows" if windows else "sentinelproof_linux",
        "name": "SentinelProof baseline for " + ("Windows" if windows else "Linux (Ubuntu)"),
        "description": "SentinelProof MVP check set", "references": "https://www.cisecurity.org/",
        "pass": passed, "fail": failed, "invalid": 0, "total_checks": len(results),
        "score": round(100 * passed / max(1, passed + failed)),
        "start_scan": datetime.now(timezone.utc).isoformat(), "end_scan": datetime.now(timezone.utc).isoformat(),
        "hash_file": "mock",
    }


@app.get("/sca/{agent_id}", dependencies=[Depends(require_token)])
def sca(agent_id: str, limit: int = 500, offset: int = 0):
    if agent_id not in STATE:
        return _items([])
    return _items([_policy(agent_id)][offset:offset + limit])


@app.get("/sca/{agent_id}/checks/{policy_id}", dependencies=[Depends(require_token)])
def sca_checks(agent_id: str, policy_id: str, limit: int = 500, offset: int = 0):
    if agent_id not in STATE:
        raise HTTPException(status_code=404, detail="Agent not found")
    defs = WINDOWS_CHECKS if agent_id == "003" else LINUX_CHECKS
    out = []
    for i, (sp_id, cis, title, rule) in enumerate(defs):
        out.append({
            "id": (92001 if agent_id == "003" else 91001) + i,
            "policy_id": policy_id, "title": title, "result": STATE[agent_id][sp_id],
            "description": title, "rationale": "See the SentinelProof check catalogue.",
            "remediation": "See the CIS Benchmark recommendation " + cis,
            "condition": "all", "rules": [{"type": "command" if rule.startswith("c:") else "file", "rule": rule}],
            "compliance": [{"key": "cis", "value": cis}, {"key": "sentinelproof", "value": sp_id}],
        })
    return _items(out[offset:offset + limit])


class SetResult(BaseModel):
    agent: str
    check: str
    result: str  # passed | failed | not applicable


@app.post("/mock/set")
def mock_set(body: SetResult):
    if body.agent not in STATE or body.check not in STATE[body.agent]:
        raise HTTPException(status_code=404, detail="unknown agent or check")
    if body.result not in ("passed", "failed", "not applicable"):
        raise HTTPException(status_code=422, detail="result must be passed, failed or not applicable")
    STATE[body.agent][body.check] = body.result
    return {"ok": True, "agent": body.agent, "check": body.check, "result": body.result}


@app.post("/mock/reset")
def mock_reset():
    STATE.clear()
    STATE.update(_initial_state())
    return {"ok": True}


@app.get("/mock/state")
def mock_state():
    return STATE
