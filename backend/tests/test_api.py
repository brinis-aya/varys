"""API tests with FastAPI's TestClient (section 12): auth, roles, immutability, scans, export."""
from __future__ import annotations

import time

import pytest
from sqlalchemy import text

from app.db import engine
from app.services import alerts, scan_runner
from app.services.scanner.nmap_parser import HostInfo, PortInfo
from tests.conftest import ADMIN


# ---------------------------------------------------------------- setup & auth (F11, F12)
def test_first_run_setup_only_once(client):
    assert client.get("/api/setup/status").json() == {"admin_exists": False}
    r = client.post("/api/setup/admin", json=ADMIN)
    assert r.status_code == 201
    assert r.json()["user"]["role"] == "admin"
    assert client.get("/api/setup/status").json() == {"admin_exists": True}
    r2 = client.post("/api/setup/admin", json={"username": "evil", "password": "Ev1lPassword!"})
    assert r2.status_code == 409


def test_setup_rejects_weak_password(client):
    r = client.post("/api/setup/admin", json={"username": "admin", "password": "short"})
    assert r.status_code == 422


@pytest.mark.parametrize("path", ["/api/devices", "/api/evidence", "/api/summary", "/api/scans", "/api/checks",
                                  "/api/network/map", "/api/users", "/api/evidence/verify"])
def test_routes_require_token(client, path):
    assert client.get(path).status_code == 401


def test_invalid_token_rejected(client, admin_headers):
    assert client.get("/api/devices", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401


def test_login_and_logout_revokes_token(client, admin_headers):
    r = client.post("/api/auth/login", json=ADMIN)
    assert r.status_code == 200
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert r.json()["expires_in"] == 3600
    assert client.get("/api/auth/me", headers=h).json()["username"] == "admin"
    assert client.post("/api/auth/logout", headers=h).status_code == 204
    assert client.get("/api/auth/me", headers=h).status_code == 401


def test_login_throttled_after_failures(client, admin_headers):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    r = client.post("/api/auth/login", json=ADMIN)
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0


def test_password_change(client, admin_headers):
    r = client.post("/api/auth/change-password", headers=admin_headers,
                    json={"current_password": ADMIN["password"], "new_password": "N3wPassword123"})
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=admin_headers).status_code == 401  # old token revoked
    assert client.post("/api/auth/login", json={"username": "admin", "password": "N3wPassword123"}).status_code == 200


# ---------------------------------------------------------------- roles & users (F18, F19)
def test_viewer_cannot_do_admin_actions(client, viewer_headers):
    assert client.post("/api/scans/network", json={"target": "192.168.56.0/24"}, headers=viewer_headers).status_code == 403
    assert client.post("/api/scans/wazuh", headers=viewer_headers).status_code == 403
    assert client.get("/api/users", headers=viewer_headers).status_code == 403
    assert client.post("/api/users", json={"username": "x1x", "password": "Passw0rdPassw0rd"},
                       headers=viewer_headers).status_code == 403
    assert client.get("/api/settings", headers=viewer_headers).status_code == 403
    assert client.post("/api/reports/ai", json={"days": 7}, headers=viewer_headers).status_code == 403
    # but can read
    assert client.get("/api/summary", headers=viewer_headers).status_code == 200
    assert client.get("/api/evidence", headers=viewer_headers).status_code == 200
    assert client.get("/api/evidence/export?format=csv", headers=viewer_headers).status_code == 200


def test_user_management_rules(client, admin_headers, viewer_headers):
    users = client.get("/api/users", headers=admin_headers).json()
    me = next(u for u in users if u["username"] == "admin")
    viewer = next(u for u in users if u["username"] == "auditor")
    assert client.delete(f"/api/users/{me['id']}", headers=admin_headers).status_code == 400
    assert client.patch(f"/api/users/{me['id']}", json={"role": "viewer"}, headers=admin_headers).status_code == 400
    assert client.post("/api/users", json={"username": "auditor", "password": "Aud1torPassw0rd"},
                       headers=admin_headers).status_code == 409
    # promoting the viewer invalidates their old token
    assert client.patch(f"/api/users/{viewer['id']}", json={"role": "admin"}, headers=admin_headers).status_code == 200
    assert client.get("/api/summary", headers=viewer_headers).status_code == 401
    assert client.delete(f"/api/users/{viewer['id']}", headers=admin_headers).status_code == 204


# ---------------------------------------------------------------- scans + evidence
def _fake_scan(hosts):
    def run(net, ports, **_kw):
        return hosts, {"engine": "fake", "discovery": "", "ports": ""}
    return run


def _wait(client, headers, run_id, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        run = client.get(f"/api/scans/{run_id}", headers=headers).json()
        if run["status"] in ("finished", "failed"):
            return run
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def _network_scan(client, headers, monkeypatch, hosts, target="192.168.56.0/24"):
    monkeypatch.setattr(scan_runner, "run_network_scan", _fake_scan(hosts))
    r = client.post("/api/scans/network", json={"target": target}, headers=headers)
    assert r.status_code == 202, r.text
    run = _wait(client, headers, r.json()["id"])
    assert run["status"] == "finished", run
    return run


def bad_host(ports=(22, 23)):
    return HostInfo(ip="192.168.56.20", hostname="linux-bad", os="Linux",
                    ports=[PortInfo(port=p, service={22: "ssh", 23: "telnet", 8080: "http-proxy"}.get(p))
                           for p in ports])


def good_host():
    return HostInfo(ip="192.168.56.10", hostname="linux-good", ports=[PortInfo(port=443, service="https")])


def test_scan_target_validation(client, admin_headers):
    for target in ("8.8.8.0/24", "10.0.0.0/8", "not-an-ip"):
        r = client.post("/api/scans/network", json={"target": target}, headers=admin_headers)
        assert r.status_code == 422, target


def test_network_scan_creates_devices_and_evidence(client, admin_headers, monkeypatch):
    run = _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    assert run["summary"]["hosts_up"] == 2
    devices = client.get("/api/devices", headers=admin_headers).json()
    assert {d["ip"] for d in devices} == {"192.168.56.10", "192.168.56.20"}
    bad = next(d for d in devices if d["ip"] == "192.168.56.20")
    assert bad["risk_level"] == "critical" and bad["failed"] >= 2

    ev = client.get("/api/evidence", params={"device_id": bad["id"], "result": "fail"}, headers=admin_headers).json()
    assert {"NET-TELNET", "NET-SSH-UNEXPECTED"} <= {e["check_id"] for e in ev["items"]}
    one = client.get(f"/api/evidence/{ev['items'][0]['id']}", headers=admin_headers).json()
    assert one["hash_valid"] is True and one["content_hash"] == one["computed_hash"]
    assert one["collected_at"].endswith("Z")

    detail = client.get(f"/api/devices/{bad['id']}", headers=admin_headers).json()
    assert [p["port"] for p in detail["ports"]] == [22, 23]
    assert detail["ports"][1]["risk"] == "critical"

    summary = client.get("/api/summary", headers=admin_headers).json()
    assert summary["devices"]["total"] == 2 and summary["checks"]["fail"] >= 2
    assert summary["top_failures"][0]["severity"] == "critical"
    assert 0 <= summary["posture"]["score"] < 100 and summary["posture"]["grade"] in "ABCDF"
    assert summary["trend"][-1]["fail"] >= 2
    chain = summary["chain"]
    assert all(chain[i]["prev_hash"] == chain[i - 1]["content_hash"] for i in range(1, len(chain)))
    assert client.get("/api/evidence/verify", headers=admin_headers).json()["valid"] is True
    m = client.get("/api/network/map", headers=admin_headers).json()
    assert m["subnets"][0]["subnet"] == "192.168.56.0/24"


def test_drift_new_port_and_alert(client, admin_headers, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "send_telegram", lambda cfg, text: sent.append(text))
    r = client.put("/api/settings", headers=admin_headers, json={
        "alerts.telegram.enabled": True, "telegram.bot_token": "123:abc", "telegram.chat_id": "42"})
    assert r.status_code == 200
    assert r.json()["values"]["telegram.bot_token"] is True  # secret never returned

    _network_scan(client, admin_headers, monkeypatch, [bad_host((22,))])
    run2 = _network_scan(client, admin_headers, monkeypatch, [bad_host((22, 8080))])
    assert run2["summary"]["regressions"] >= 1
    drift = client.get("/api/evidence", params={"drift": "pass_to_fail"}, headers=admin_headers).json()["items"]
    assert "NET-NEW-PORTS" in {e["check_id"] for e in drift}
    assert sent and "PASS to FAIL" in sent[0]

    # fix applied: port closed again -> fail_to_pass with new evidence
    _network_scan(client, admin_headers, monkeypatch, [bad_host((22,))])
    fixed = client.get("/api/evidence", params={"drift": "fail_to_pass"}, headers=admin_headers).json()["items"]
    assert "NET-NEW-PORTS" in {e["check_id"] for e in fixed}


def test_unanswered_device_marked_down_without_crash(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    _network_scan(client, admin_headers, monkeypatch, [good_host()])
    devices = {d["ip"]: d for d in client.get("/api/devices", headers=admin_headers).json()}
    assert devices["192.168.56.20"]["status"] == "down"


def test_scan_failure_is_recorded(client, admin_headers, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("nmap exploded")
    monkeypatch.setattr(scan_runner, "run_network_scan", boom)
    r = client.post("/api/scans/network", json={"target": "192.168.56.0/24"}, headers=admin_headers)
    run = _wait(client, admin_headers, r.json()["id"])
    assert run["status"] == "failed" and "nmap exploded" in run["error"]


# ---------------------------------------------------------------- immutability
def test_evidence_cannot_be_modified(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host()])
    ev_id = client.get("/api/evidence", headers=admin_headers).json()["items"][0]["id"]
    for method in ("put", "patch", "delete"):
        r = getattr(client, method)(f"/api/evidence/{ev_id}", headers=admin_headers)
        assert r.status_code == 405, method
    # also refused at the database level (triggers)
    with pytest.raises(Exception, match="immutable"):
        with engine.begin() as conn:
            conn.execute(text("UPDATE evidence SET result='pass'"))
    with pytest.raises(Exception, match="immutable"):
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM evidence"))


def test_tampering_is_detected(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host()])
    with engine.begin() as conn:  # an attacker with raw DB access removes the trigger first
        on_table = " ON evidence" if engine.dialect.name == "postgresql" else ""
        conn.execute(text(f"DROP TRIGGER evidence_no_update{on_table}"))
        conn.execute(text("UPDATE evidence SET result='pass' WHERE check_id='NET-TELNET'"))
    report = client.get("/api/evidence/verify", headers=admin_headers).json()
    assert report["valid"] is False and len(report["tampered_records"]) == 1
    tampered = report["tampered_records"][0]
    assert client.get(f"/api/evidence/ev_{tampered:06d}", headers=admin_headers).json()["hash_valid"] is False


# ---------------------------------------------------------------- wazuh (F4, F5)
class FakeWazuh:
    results = {"SP-L-001": "failed", "SP-L-002": "passed"}

    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def agents(self):
        return [{"id": "000", "name": "manager", "ip": "127.0.0.1", "status": "active"},
                {"id": "001", "name": "linux-bad", "ip": "192.168.56.20", "status": "active",
                 "os": {"name": "Ubuntu", "version": "22.04", "platform": "ubuntu"}}]

    def sca_policies(self, agent_id):
        return [{"policy_id": "sentinelproof_linux", "name": "SentinelProof Linux"}]

    def sca_checks(self, agent_id, policy_id):
        return [{"id": i, "title": "x", "result": r, "compliance": [{"key": "sentinelproof", "value": cid}]}
                for i, (cid, r) in enumerate(self.results.items())] + [
            {"id": 99, "title": "Some other CIS rule", "result": "failed", "compliance": []}]


def test_wazuh_collection(client, admin_headers, monkeypatch):
    monkeypatch.setattr(scan_runner, "WazuhClient", FakeWazuh)
    r = client.post("/api/scans/wazuh", headers=admin_headers)
    run = _wait(client, admin_headers, r.json()["id"])
    assert run["status"] == "finished", run
    assert run["summary"]["agents"] == 1 and run["summary"]["evidence"] == 2
    ev = client.get("/api/evidence", params={"source": "wazuh_sca"}, headers=admin_headers).json()["items"]
    by = {e["check_id"]: e for e in ev}
    assert by["SP-L-001"]["result"] == "fail" and by["SP-L-002"]["result"] == "pass"
    assert by["SP-L-001"]["expected_value"] == "PermitRootLogin no"
    assert "CIS Ubuntu" in by["SP-L-001"]["standard_ref"]
    # Scenario 3: someone re-enables SSH password login -> pass to fail on the next check
    monkeypatch.setattr(FakeWazuh, "results", {"SP-L-001": "failed", "SP-L-002": "failed"})
    r = client.post("/api/scans/wazuh", headers=admin_headers)
    run = _wait(client, admin_headers, r.json()["id"])
    assert run["summary"]["regressions"] == 1


def test_switched_off_agent_marked_down(client, admin_headers, monkeypatch):
    monkeypatch.setattr(scan_runner, "WazuhClient", FakeWazuh)
    _wait(client, admin_headers, client.post("/api/scans/wazuh", headers=admin_headers).json()["id"])
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    _network_scan(client, admin_headers, monkeypatch, [good_host()])  # the agent machine is off
    devices = {d["ip"]: d for d in client.get("/api/devices", headers=admin_headers).json()}
    assert devices["192.168.56.20"]["wazuh_agent_id"] == "001"
    assert devices["192.168.56.20"]["status"] == "down"


def test_wazuh_not_configured_fails_cleanly(client, admin_headers):
    r = client.post("/api/scans/wazuh", headers=admin_headers)
    run = _wait(client, admin_headers, r.json()["id"])
    assert run["status"] == "failed" and "not configured" in run["error"]


# ---------------------------------------------------------------- export, reports, schedules
def test_export_csv_and_pdf(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host()])
    r = client.get("/api/evidence/export", params={"format": "csv", "days": 30}, headers=admin_headers)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    body = r.content.decode("utf-8-sig")
    assert body.splitlines()[0].startswith("id,collected_at")
    assert "NET-TELNET" in body
    r = client.get("/api/evidence/export", params={"format": "pdf", "days": 30}, headers=admin_headers)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")


def test_ai_report_fallback_without_key(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host()])
    r = client.post("/api/reports/ai", json={"days": 30}, headers=admin_headers)
    assert r.status_code == 201
    rep = r.json()
    assert rep["used_fallback"] is True and "## Overview" in rep["content"]
    assert "192.168.56.20" not in rep["input_summary"]  # no IPs sent to the model


def test_schedules_crud(client, admin_headers):
    r = client.post("/api/schedules", headers=admin_headers,
                    json={"name": "lab", "kind": "network", "target": "192.168.56.0/24", "interval_minutes": 15})
    assert r.status_code == 201
    sid = r.json()["id"]
    assert client.post("/api/schedules", headers=admin_headers, json={
        "name": "bad", "kind": "network", "target": "8.8.8.8", "interval_minutes": 15}).status_code == 422
    assert client.post("/api/schedules", headers=admin_headers, json={
        "name": "fast", "kind": "wazuh", "interval_minutes": 1}).status_code == 422
    r = client.put(f"/api/schedules/{sid}", headers=admin_headers,
                   json={"name": "lab", "kind": "wazuh", "interval_minutes": 60, "enabled": False})
    assert r.json()["target"] is None and r.json()["enabled"] is False
    assert client.delete(f"/api/schedules/{sid}", headers=admin_headers).status_code == 204


def test_audit_log_records_actions(client, admin_headers):
    client.post("/api/auth/login", json={"username": "admin", "password": "nope"})
    actions = [a["action"] for a in client.get("/api/audit-log", headers=admin_headers).json()]
    assert "setup.admin_created" in actions and "auth.login_failed" in actions


def test_errors_do_not_leak_internals(client, admin_headers):
    r = client.get("/api/evidence/ev_abc", headers=admin_headers)
    assert r.status_code == 404 and "Traceback" not in r.text
