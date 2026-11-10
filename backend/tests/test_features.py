"""Tests for remediation, compliance, vulnerabilities, asset context, auditor links,
agent installer, chain anchoring and the weekly digest."""
from __future__ import annotations

from datetime import timedelta

import httpx
import pytest

from app.data.compliance import CHECK_CONTROLS, FIX_COMMANDS
from app.data.catalogue import NETWORK_RULES, WAZUH_CHECKS
from app.db import SessionLocal
from app.models import ShareLink, utcnow
from app.services import alerts, anchor, vulns
from app.services.scanner.nmap_parser import HostInfo, PortInfo
from tests.test_api import _network_scan, bad_host, good_host


def old_ssh_host():
    return HostInfo(ip="192.168.56.30", hostname="old-ssh",
                    ports=[PortInfo(port=22, service="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.1"),
                           PortInfo(port=21, service="ftp", product="vsftpd", version="2.3.4")])


# ---------------------------------------------------------------- catalogue data
def test_every_check_has_fix_commands_and_a_framework_mapping():
    ids = [r["check_id"] for r in NETWORK_RULES] + [c["check_id"] for c in WAZUH_CHECKS]
    for cid in ids:
        assert cid in FIX_COMMANDS, cid
        assert set(CHECK_CONTROLS[cid]) == {"iso27001", "nis2", "dz-18-07"}, cid


# ---------------------------------------------------------------- vulnerabilities
@pytest.mark.parametrize("product,version,cve,expected", [
    ("OpenSSH", "8.9p1 Ubuntu 3ubuntu0.6", "CVE-2024-6387", True),
    ("OpenSSH", "9.8p1", "CVE-2024-6387", False),
    ("OpenSSH", "8.4p1", "CVE-2024-6387", False),
    ("OpenSSH", "7.4", "CVE-2018-15473", True),
    ("vsftpd", "2.3.4", "CVE-2011-2523", True),
    ("vsftpd", "3.0.5", "CVE-2011-2523", False),
    ("Apache httpd", "2.4.49", "CVE-2021-41773", True),
    ("Apache httpd", "2.4.50", "CVE-2021-41773", False),
    ("Apache httpd", "2.4.50", "CVE-2021-42013", True),
    ("Samba smbd", "4.5.12", "CVE-2017-7494", False),
    ("Samba smbd", "4.6.2", "CVE-2017-7494", True),
])
def test_version_matching(product, version, cve, expected):
    found = {m.cve for m in vulns.match_service(product, version)}
    assert (cve in found) is expected


def test_no_match_without_version():
    assert vulns.match_service("OpenSSH", None) == []
    assert vulns.match_service(None, "1.0") == []


def test_feed_validation_rejects_bad_entries():
    with pytest.raises(ValueError):
        vulns.validate_feed([{"cve": "nope", "product": "x", "ranges": [["", "1"]]}])
    with pytest.raises(ValueError):
        vulns.validate_feed({"cve": "CVE-2020-0001"})
    ok = vulns.validate_feed([{"cve": "CVE-2020-0001", "product": "Foo", "ranges": [["1.0", "1.5"]]}])
    assert ok[0]["severity"] == "high"


def test_known_vuln_check_and_api(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [old_ssh_host(), good_host()])
    ev = client.get("/api/evidence", params={"check_id": "NET-KNOWN-VULN"}, headers=admin_headers).json()["items"]
    by_ip = {e["device_ip"]: e for e in ev}
    assert by_ip["192.168.56.30"]["result"] == "fail"
    assert "CVE-2011-2523" in by_ip["192.168.56.30"]["observed_value"]
    assert by_ip["192.168.56.10"]["result"] == "pass"
    v = client.get("/api/vulnerabilities", headers=admin_headers).json()
    assert {i["cve"] for i in v["items"]} >= {"CVE-2011-2523", "CVE-2024-6387"}
    assert v["items"][0]["severity"] == "critical"
    # custom feed (admin only) adds a match
    feed = [{"cve": "CVE-2099-0001", "product": "OpenSSH", "ranges": [["8.0", "9.0"]], "severity": "low"}]
    assert client.put("/api/vulnerabilities/feed", json=feed, headers=admin_headers).status_code == 200
    v = client.get("/api/vulnerabilities", headers=admin_headers).json()
    assert "CVE-2099-0001" in {i["cve"] for i in v["items"]}
    assert client.put("/api/vulnerabilities/feed", json=[{"x": 1}], headers=admin_headers).status_code == 422
    assert client.delete("/api/vulnerabilities/feed", headers=admin_headers).status_code == 204


# ---------------------------------------------------------------- remediation
def _tickets(client, headers, **params):
    return client.get("/api/remediation", params=params, headers=headers).json()


def test_failures_open_tickets_and_a_pass_closes_them_with_proof(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22, 23))])
    data = _tickets(client, admin_headers, status="active")
    telnet = next(t for t in data["items"] if t["check"]["check_id"] == "NET-TELNET")
    assert telnet["status"] == "open" and telnet["due_date"] and telnet["check"]["fix_commands"]["linux"]
    assert telnet["opened_evidence_id"].startswith("ev_")

    # telnet closed on the next scan -> fixed, proven by the passing record
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22,))])
    t = next(t for t in _tickets(client, admin_headers)["items"] if t["id"] == telnet["id"])
    assert t["status"] == "fixed" and t["fixed_evidence_id"]
    proof = client.get(f"/api/evidence/{t['fixed_evidence_id']}", headers=admin_headers).json()
    assert proof["result"] == "pass" and proof["check_id"] == "NET-TELNET"

    # comes back -> re-opened (regression)
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22, 23))])
    t = next(t for t in _tickets(client, admin_headers)["items"] if t["id"] == telnet["id"])
    assert t["status"] == "open" and t["reopen_count"] == 1


def test_ticket_update_rules(client, admin_headers, viewer_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22, 23))])
    t = _tickets(client, admin_headers, status="active")["items"][0]
    url = f"/api/remediation/{t['id']}"
    assert client.patch(url, json={"owner": "x"}, headers=viewer_headers).status_code == 403
    r = client.patch(url, json={"status": "accepted_risk"}, headers=admin_headers)
    assert r.status_code == 422  # a reason is required
    r = client.patch(url, json={"status": "accepted_risk", "risk_reason": "legacy device, isolated VLAN",
                                "risk_review_date": "2027-01-31", "owner": "Aya"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk" and r.json()["owner"] == "Aya"
    assert client.patch(url, json={"due_date": "31/12/2026"}, headers=admin_headers).status_code == 422
    assert client.patch(url, json={"status": "fixed"}, headers=admin_headers).status_code == 422
    log = client.get("/api/audit-log", headers=admin_headers).json()
    assert any(e["action"] == "remediation.updated" for e in (log["items"] if isinstance(log, dict) else log))


def test_fixed_ticket_cannot_be_reopened_by_hand(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22, 23))])
    _network_scan(client, admin_headers, monkeypatch, [bad_host(ports=(22,))])
    t = _tickets(client, admin_headers, status="fixed")["items"][0]
    r = client.patch(f"/api/remediation/{t['id']}", json={"status": "open"}, headers=admin_headers)
    assert r.status_code == 409


# ---------------------------------------------------------------- devices & scoring
def test_device_context_and_weighted_score(client, admin_headers, viewer_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    devices = client.get("/api/devices", headers=admin_headers).json()
    bad = next(d for d in devices if d["ip"] == "192.168.56.20")
    before = client.get("/api/summary", headers=admin_headers).json()["posture"]["score"]
    assert client.patch(f"/api/devices/{bad['id']}", json={"criticality": "critical"},
                        headers=viewer_headers).status_code == 403
    r = client.patch(f"/api/devices/{bad['id']}", json={"criticality": "critical", "owner": "IT team",
                                                         "tags": "finance, linux"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["criticality"] == "critical" and r.json()["owner"] == "IT team"
    tickets = client.get("/api/remediation", params={"device_id": bad["id"]}, headers=admin_headers).json()["items"]
    assert tickets and all(t["owner"] == "IT team" for t in tickets)
    assert client.patch(f"/api/devices/{bad['id']}", json={"criticality": "extreme"},
                        headers=admin_headers).status_code == 422
    after = client.get("/api/summary", headers=admin_headers).json()["posture"]["score"]
    assert after < before  # failures on a critical asset weigh more
    detail = client.get(f"/api/devices/{bad['id']}", headers=admin_headers).json()
    telnet = next(c for c in detail["checks"] if c["check_id"] == "NET-TELNET")
    assert telnet["ticket"]["status"] == "open" and "linux" in telnet["fix_commands"]


# ---------------------------------------------------------------- compliance
def test_compliance_scores(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    data = client.get("/api/compliance", headers=admin_headers).json()
    iso = next(f for f in data["frameworks"] if f["id"] == "iso27001")
    assert 0 < iso["score"] < 100
    crypto = next(c for c in iso["controls"] if c["id"] == "A.8.24")
    assert crypto["failed"] >= 1 and any(f["check_id"] == "NET-TELNET" for f in crypto["failing"])
    logging_ctl = next(c for c in iso["controls"] if c["id"] == "A.8.15")
    assert logging_ctl["score"] is None  # no Wazuh data yet: not covered, not failed
    assert data["trend"] and "iso27001" in data["trend"][-1]
    assert data["disclaimer"]
    summary = client.get("/api/summary", headers=admin_headers).json()
    assert {c["id"] for c in summary["compliance"]} == {"iso27001", "nis2", "dz-18-07"}
    assert summary["remediation"]["open"] >= 1


# ---------------------------------------------------------------- auditor share links
def test_share_link_lifecycle(client, admin_headers, viewer_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    assert client.post("/api/share-links", json={"label": "x"}, headers=viewer_headers).status_code == 403
    r = client.post("/api/share-links", json={"label": "Auditor - Q4", "days": 7}, headers=admin_headers)
    assert r.status_code == 201
    token = r.json()["token"]
    assert "token" not in client.get("/api/share-links", headers=admin_headers).json()[0]

    base = f"/api/share/{token}"
    ov = client.get(base)  # no Authorization header
    assert ov.status_code == 200 and ov.json()["link"]["label"] == "Auditor - Q4"
    assert ov.json()["posture"]["score"] is not None
    page = client.get(f"{base}/evidence").json()
    assert page["total"] > 0
    one = client.get(f"{base}/evidence/{page['items'][0]['id']}").json()
    assert one["hash_valid"] is True
    assert client.get(f"{base}/verify").json()["valid"] is True
    pdf = client.get(f"{base}/export", params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    # read-only: no write route exists under the share prefix
    assert client.delete(f"{base}/evidence/{page['items'][0]['id']}").status_code == 405

    links = client.get("/api/share-links", headers=admin_headers).json()
    assert links[0]["use_count"] >= 5
    assert client.delete(f"/api/share-links/{links[0]['id']}", headers=admin_headers).status_code == 204
    assert client.get(base).status_code == 404


def test_expired_or_unknown_share_link_is_refused(client, admin_headers):
    r = client.post("/api/share-links", json={"label": "short", "days": 1}, headers=admin_headers)
    token = r.json()["token"]
    with SessionLocal() as db:
        link = db.query(ShareLink).first()
        link.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    assert client.get(f"/api/share/{token}").status_code == 404
    assert client.get("/api/share/" + "A" * 43).status_code == 404


# ---------------------------------------------------------------- agent installer
def test_agent_install_commands(client, admin_headers, viewer_headers):
    r = client.get("/api/agents/install", params={"platform": "linux", "manager": "10.0.0.5", "name": "web-01"},
                   headers=admin_headers)
    assert r.status_code == 200
    s = r.json()["script"]
    assert 'WAZUH_MANAGER="10.0.0.5"' in s and "sca.remote_commands=1" in s and "web-01" in s
    w = client.get("/api/agents/install", params={"platform": "windows", "manager": "10.0.0.5"},
                   headers=admin_headers).json()["script"]
    assert "msiexec" in w and "$env:COMPUTERNAME" in w
    # shell injection through the parameters is refused
    for bad in ("10.0.0.5; rm -rf /", "$(id)", "a b"):
        assert client.get("/api/agents/install", params={"platform": "linux", "manager": bad},
                          headers=admin_headers).status_code == 422
    assert client.get("/api/agents/install", params={"platform": "linux", "manager": "x"},
                      headers=viewer_headers).status_code == 403
    assert client.get("/api/agents/install", params={"platform": "linux"},
                      headers=admin_headers).status_code == 422  # no manager known


# ---------------------------------------------------------------- chain anchoring
def test_tsa_request_is_valid_der():
    digest = bytes(range(32))
    req = anchor.build_tsa_request(digest, nonce=123456789)
    assert req[0] == 0x30 and req[1] == len(req) - 2
    assert anchor.SHA256_OID in req and digest in req and req.endswith(b"\x01\x01\xff")


def _fake_tsa(captured):
    def post(url, content, headers, timeout):
        captured["url"] = url
        captured["req"] = content
        digest = content[content.index(b"\x04\x20") + 2:][:32]
        # TimeStampResp: SEQUENCE { PKIStatusInfo { INTEGER 0 }, token (here: just bytes containing the digest) }
        token = b"\x30\x24\x04\x20" + digest + b"\x05\x00"
        body = b"\x30" + bytes([5 + len(token)]) + b"\x30\x03\x02\x01\x00" + token
        return httpx.Response(200, content=body)
    return post


def test_anchor_with_tsa_and_verify(client, admin_headers, monkeypatch):
    assert client.post("/api/anchors", headers=admin_headers).status_code == 422  # no evidence yet
    _network_scan(client, admin_headers, monkeypatch, [good_host()])
    captured = {}
    monkeypatch.setattr(anchor.httpx, "post", _fake_tsa(captured))
    r = client.post("/api/anchors", headers=admin_headers)
    assert r.status_code == 201, r.text
    a = r.json()[0]
    assert a["method"] == "tsa" and a["status"] == "ok" and a["has_token"]
    assert captured["url"] == "https://freetsa.org/tsr"
    v = client.get(f"/api/anchors/{a['id']}/verify", headers=admin_headers).json()
    assert v["valid"] is True, v
    tok = client.get(f"/api/anchors/{a['id']}/token", headers=admin_headers)
    assert tok.status_code == 200 and tok.headers["content-type"] == "application/timestamp-reply"


def test_anchor_detects_rewritten_history(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host()])
    monkeypatch.setattr(anchor.httpx, "post", _fake_tsa({}))
    a = client.post("/api/anchors", headers=admin_headers).json()[0]
    from sqlalchemy import text

    from app.db import engine
    with engine.begin() as conn:  # an attacker with database access bypasses the triggers
        conn.execute(text("DROP TRIGGER IF EXISTS evidence_no_update"))
        conn.execute(text(f"UPDATE evidence SET content_hash='sha256:{'f' * 64}' "
                          f"WHERE id={int(a['head_evidence_id'][3:])}"))
    v = client.get(f"/api/anchors/{a['id']}/verify", headers=admin_headers).json()
    assert v["valid"] is False and v["problems"]


def test_anchor_failure_is_recorded_not_raised(client, admin_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host()])

    def down(*_a, **_k):
        raise httpx.ConnectError("no network")
    monkeypatch.setattr(anchor.httpx, "post", down)
    sent = []
    monkeypatch.setattr(alerts, "send_email", lambda cfg, s, b: sent.append(b))
    client.put("/api/settings", json={"anchor.email": True}, headers=admin_headers)
    rows = client.post("/api/anchors", headers=admin_headers).json()
    assert {(x["method"], x["status"]) for x in rows} == {("tsa", "failed"), ("email", "ok")}
    assert sent and "Chain head hash" in sent[0]


# ---------------------------------------------------------------- weekly digest
def test_digest_preview_and_send(client, admin_headers, viewer_headers, monkeypatch):
    _network_scan(client, admin_headers, monkeypatch, [good_host(), bad_host()])
    assert client.get("/api/digest/preview", headers=viewer_headers).status_code == 403
    p = client.get("/api/digest/preview", headers=admin_headers).json()
    assert p["data"]["open_tickets"] >= 1 and len(p["data"]["top"]) <= 3
    assert "Fix these first" in p["body"] and p["subject"].startswith("[Varys]")
    assert client.post("/api/digest/send", headers=admin_headers).status_code == 400  # no channel enabled
    sent = []
    monkeypatch.setattr(alerts, "send_telegram", lambda cfg, text: sent.append(text))
    client.put("/api/settings", json={"alerts.telegram.enabled": True}, headers=admin_headers)
    r = client.post("/api/digest/send", headers=admin_headers)
    assert r.status_code == 200 and r.json()["sent"] == ["telegram"] and "Security score" in sent[0]
