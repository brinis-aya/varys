"""Remediation, compliance, vulnerabilities, agent installer, chain anchors, weekly digest
and auditor share-link management."""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip, get_current_user, require_admin
from app.models import ChainAnchor, Check, Device, Remediation, ShareLink, User, utcnow
from app.routers.devices import latest_ports
from app.services import alerts, anchor, compliance, digest, scan_runner, settings_store, vulns
from app.services.queries import latest_evidence
from app.services.remediation import SETTABLE, priority

router = APIRouter(prefix="/api", tags=["features"])


# ================================================================ remediation
def ticket_out(t: Remediation, checks: dict[int, Check], devices: dict[int, Device]) -> dict:
    c, d = checks.get(t.check_ref_id), devices.get(t.device_id)
    today = date.today().isoformat()
    return {
        "id": t.id, "status": t.status, "owner": t.owner, "due_date": t.due_date, "note": t.note,
        "risk_reason": t.risk_reason, "risk_review_date": t.risk_review_date,
        "overdue": t.status in ("open", "in_progress") and bool(t.due_date) and t.due_date < today,
        "opened_at": t.opened_at, "updated_at": t.updated_at, "updated_by": t.updated_by, "fixed_at": t.fixed_at,
        "opened_evidence_id": f"ev_{t.opened_evidence_id:06d}" if t.opened_evidence_id else None,
        "fixed_evidence_id": f"ev_{t.fixed_evidence_id:06d}" if t.fixed_evidence_id else None,
        "reopen_count": t.reopen_count,
        "priority": priority(c.severity if c else "medium", d.criticality if d else "normal", t.due_date, t.status),
        "check": {"id": c.id, "check_id": c.check_id, "title": c.title, "severity": c.severity, "source": c.source,
                  "platform": c.platform, "remediation": c.remediation,
                  "fix_commands": json.loads(c.fix_commands) if c.fix_commands else None} if c else None,
        "device": {"id": d.id, "ip": d.ip, "name": d.display_name, "criticality": d.criticality,
                   "os": d.os, "owner": d.owner} if d else None,
    }


@router.get("/remediation")
def list_tickets(
    status_: Literal["open", "in_progress", "accepted_risk", "fixed", "active"] | None = Query(None, alias="status"),
    device_id: int | None = None,
    overdue: bool = False,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(Remediation)
    if status_ == "active":
        stmt = stmt.where(Remediation.status.in_(("open", "in_progress")))
    elif status_:
        stmt = stmt.where(Remediation.status == status_)
    if device_id is not None:
        stmt = stmt.where(Remediation.device_id == device_id)
    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}
    items = [ticket_out(t, checks, devices) for t in db.scalars(stmt)]
    if overdue:
        items = [i for i in items if i["overdue"]]
    order = {"open": 0, "in_progress": 0, "accepted_risk": 1, "fixed": 2}
    items.sort(key=lambda i: (order.get(i["status"], 3), -i["priority"], i["due_date"] or "9999"))
    all_t = db.scalars(select(Remediation)).all()
    today = date.today().isoformat()
    return {
        "items": items,
        "counts": {
            "open": sum(1 for t in all_t if t.status == "open"),
            "in_progress": sum(1 for t in all_t if t.status == "in_progress"),
            "accepted_risk": sum(1 for t in all_t if t.status == "accepted_risk"),
            "fixed": sum(1 for t in all_t if t.status == "fixed"),
            "overdue": sum(1 for t in all_t if t.status in ("open", "in_progress") and t.due_date
                           and t.due_date < today),
        },
    }


class TicketUpdate(BaseModel):
    status: Literal["open", "in_progress", "accepted_risk"] | None = None
    owner: str | None = Field(None, max_length=128)
    due_date: str | None = Field(None, max_length=10)
    note: str | None = Field(None, max_length=4000)
    risk_reason: str | None = Field(None, max_length=2000)
    risk_review_date: str | None = Field(None, max_length=10)

    @field_validator("due_date", "risk_review_date")
    @classmethod
    def _date(cls, v):
        if v:
            date.fromisoformat(v)
        return v or None


@router.patch("/remediation/{ticket_id}")
def update_ticket(ticket_id: int, body: TicketUpdate, request: Request, admin: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    t = db.get(Remediation, ticket_id)
    if t is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    changes = body.model_dump(exclude_unset=True)
    if "status" in changes and changes["status"] is not None:
        if t.status == "fixed":
            raise HTTPException(status_code=409, detail="This item was fixed and proven by evidence; it re-opens "
                                                        "automatically if the check fails again")
        new = changes["status"]
        if new not in SETTABLE:
            raise HTTPException(status_code=422, detail="Invalid status")
        if new == "accepted_risk" and not (changes.get("risk_reason") or t.risk_reason):
            raise HTTPException(status_code=422, detail="Accepting a risk needs a written reason")
    for k, v in changes.items():
        if k == "status" and v is None:
            continue
        setattr(t, k, (v.strip() or None) if isinstance(v, str) else v)
    t.updated_at, t.updated_by = utcnow(), admin.username
    audit(db, "remediation.updated", username=admin.username, ip=client_ip(request), commit=False,
          detail=f"ticket {t.id}: " + ", ".join(f"{k}={v}" for k, v in changes.items())[:1500])
    db.commit()
    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}
    return ticket_out(t, checks, devices)


@router.post("/remediation/{ticket_id}/recheck", status_code=status.HTTP_202_ACCEPTED)
def recheck_ticket(ticket_id: int, request: Request, admin: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """Run the scan that can prove the fix (network scan of the device, or a Wazuh pull)."""
    t = db.get(Remediation, ticket_id)
    if t is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    c, d = db.get(Check, t.check_ref_id), db.get(Device, t.device_id)
    kind = "network" if c and c.source == "network" else "wazuh"
    target = d.ip if kind == "network" else None
    try:
        run = scan_runner.start_scan(kind, target, triggered_by=f"recheck:{admin.username}")
    except scan_runner.ScanBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - e.g. target refused
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit(db, "remediation.recheck", username=admin.username, ip=client_ip(request),
          detail=f"ticket {t.id}: {kind} scan run {run.id}")
    return {"scan_run_id": run.id, "kind": kind}


# ================================================================ compliance
DISCLAIMER = ("Indicative mapping: passing technical checks are evidence towards these controls; they do not "
              "make the organisation compliant on their own (policies, procedures and people are also needed).")


@router.get("/compliance")
def compliance_view(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {"frameworks": compliance.framework_scores(db, latest_evidence(db)),
            "trend": compliance.trend(db), "disclaimer": DISCLAIMER}


# ================================================================ vulnerabilities
@router.get("/vulnerabilities")
def list_vulnerabilities(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    entries = vulns.all_entries()
    devices = {d.id: d for d in db.scalars(select(Device))}
    items = []
    for device_id, plist in latest_ports(db).items():
        d = devices.get(device_id)
        for m in vulns.match_ports([{"port": p.port, "product": p.product, "version": p.version} for p in plist],
                                   entries):
            items.append({**m.to_dict(), "device_id": device_id, "device": d.display_name if d else None,
                          "ip": d.ip if d else None, "criticality": d.criticality if d else None})
    items.sort(key=lambda i: (-vulns.SEVERITY_RANK[i["severity"]], -(i["cvss"] or 0), i["ip"] or ""))
    custom = vulns.custom_feed()
    return {
        "items": items,
        "feed": {"builtin": len(vulns.BUILTIN), "custom": len(custom)},
        "note": ("Matches are based on the version the service announces. Linux distributions backport fixes "
                 "without changing that number: confirm with the installed package version."),
    }


@router.put("/vulnerabilities/feed")
def upload_feed(request: Request, entries: list = Body(...), admin: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    try:
        clean = vulns.validate_feed(entries)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    vulns.feed_path().write_text(json.dumps(clean, indent=1), encoding="utf-8")
    audit(db, "vulns.feed_uploaded", username=admin.username, ip=client_ip(request), detail=f"{len(clean)} entries")
    return {"custom": len(clean)}


@router.delete("/vulnerabilities/feed", status_code=status.HTTP_204_NO_CONTENT)
def delete_feed(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    vulns.feed_path().unlink(missing_ok=True)
    audit(db, "vulns.feed_removed", username=admin.username, ip=client_ip(request))


# ================================================================ agent installer
_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:")


def _safe(value: str, what: str) -> str:
    if not value or len(value) > 128 or not set(value) <= _SAFE:
        raise HTTPException(status_code=422, detail=f"{what} may only contain letters, digits and . - _ :")
    return value


@router.get("/agents/install")
def agent_install(
    platform: Literal["linux", "windows"],
    manager: str | None = Query(None, max_length=128),
    name: str | None = Query(None, max_length=128),
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Ready-to-paste commands that install a Wazuh agent, enrol it and allow the Varys policy."""
    if not manager:
        manager = urlparse(str(settings_store.get_value(db, "wazuh.url") or "")).hostname or ""
    if not manager:
        raise HTTPException(status_code=422, detail="Enter the Wazuh manager address (or set the Wazuh API URL)")
    manager = _safe(manager, "Manager address")
    version = _safe(str(settings_store.get_value(db, "agents.version") or "4.9.2-1"), "Agent version")
    if platform == "linux":
        agent = _safe(name, "Agent name") if name else "$(hostname)"
        script = "\n".join([
            "# Run on the Debian/Ubuntu server as root (or prefix each line with sudo)",
            f'VER="{version}"; ARCH=$(dpkg --print-architecture)',
            'curl -fsSLo /tmp/wazuh-agent.deb '
            '"https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${VER}_${ARCH}.deb"',
            f'WAZUH_MANAGER="{manager}" WAZUH_AGENT_NAME="{agent}" dpkg -i /tmp/wazuh-agent.deb',
            "grep -q '^sca.remote_commands=1' /var/ossec/etc/local_internal_options.conf 2>/dev/null "
            "|| echo 'sca.remote_commands=1' >> /var/ossec/etc/local_internal_options.conf",
            "systemctl daemon-reload && systemctl enable --now wazuh-agent",
            "systemctl --no-pager status wazuh-agent | head -3",
        ])
    else:
        agent = _safe(name, "Agent name") if name else "$env:COMPUTERNAME"
        script = "\n".join([
            "# Run in an elevated PowerShell on the Windows machine",
            f'$msi = "$env:TEMP\\wazuh-agent-{version}.msi"',
            f'Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-{version}.msi" -OutFile $msi',
            f'Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"{manager}`" '
            f'WAZUH_AGENT_NAME=`"{agent}`""',
            '$opts = "C:\\Program Files (x86)\\ossec-agent\\local_internal_options.conf"',
            "if (-not (Select-String -Path $opts -Pattern '^sca.remote_commands=1' -Quiet -ErrorAction "
            "SilentlyContinue)) { Add-Content -Path $opts -Value 'sca.remote_commands=1' }",
            "Start-Service WazuhSvc; Get-Service WazuhSvc",
        ])
    return {
        "platform": platform, "manager": manager, "version": version, "script": script,
        "next_steps": [
            "The agent appears as 'active' in Wazuh within a minute.",
            "It receives the Varys policy from the manager's 'default' group within a few minutes.",
            "Then click Scans > Pull Wazuh checks: the server shows up in Devices with its checks.",
        ],
        "note": "The agent version must not be newer than the Wazuh manager (change it in Settings > Anchoring & summary).",
    }


# ================================================================ chain anchors
def anchor_out(a: ChainAnchor) -> dict:
    return {"id": a.id, "created_at": a.created_at, "head_hash": a.head_hash,
            "head_evidence_id": f"ev_{a.head_evidence_id:06d}", "record_count": a.record_count,
            "method": a.method, "status": a.status, "detail": a.detail, "triggered_by": a.triggered_by,
            "has_token": bool(a.token)}


@router.get("/anchors")
def list_anchors(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(ChainAnchor).order_by(ChainAnchor.id.desc()).limit(100)).all()
    return [anchor_out(a) for a in rows]


@router.post("/anchors", status_code=status.HTTP_201_CREATED)
def create_anchor(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        rows = anchor.anchor_now(db, triggered_by=admin.username)
    except anchor.AnchorError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit(db, "evidence.anchored", username=admin.username, ip=client_ip(request),
          detail=", ".join(f"{a.method}:{a.status}" for a in rows))
    return [anchor_out(a) for a in rows]


@router.get("/anchors/{anchor_id}/verify")
def verify_anchor(anchor_id: int, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    a = db.get(ChainAnchor, anchor_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Anchor not found")
    return anchor.verify_anchor(db, a)


@router.get("/anchors/{anchor_id}/token")
def anchor_token(anchor_id: int, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    a = db.get(ChainAnchor, anchor_id)
    if a is None or not a.token:
        raise HTTPException(status_code=404, detail="No timestamp token for this anchor")
    return Response(a.token, media_type="application/timestamp-reply",
                    headers={"Content-Disposition": f'attachment; filename="varys-anchor-{a.id}.tsr"'})


# ================================================================ weekly digest
@router.get("/digest/preview")
def digest_preview(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    data = digest.build(db)
    subject, body = digest.render(data, str(settings_store.get_value(db, "org.name") or ""))
    return {"data": data, "subject": subject, "body": body}


@router.post("/digest/send")
def digest_send(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        channels = digest.send(db)
    except alerts.AlertError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    audit(db, "digest.sent", username=admin.username, ip=client_ip(request), detail=", ".join(channels))
    return {"sent": channels}


# ================================================================ auditor share links
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def link_out(s: ShareLink) -> dict:
    now = datetime.now(timezone.utc)
    return {"id": s.id, "label": s.label, "created_by": s.created_by, "created_at": s.created_at,
            "expires_at": s.expires_at, "revoked": s.revoked, "last_used_at": s.last_used_at,
            "use_count": s.use_count, "active": not s.revoked and s.expires_at > now}


class ShareLinkIn(BaseModel):
    label: str = Field(..., min_length=1, max_length=128)
    days: int = Field(14, ge=1, le=90)


@router.get("/share-links")
def list_links(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return [link_out(s) for s in db.scalars(select(ShareLink).order_by(ShareLink.id.desc()))]


@router.post("/share-links", status_code=status.HTTP_201_CREATED)
def create_link(body: ShareLinkIn, request: Request, admin: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    token = secrets.token_urlsafe(32)
    s = ShareLink(token_hash=token_hash(token), label=body.label.strip(), created_by=admin.username,
                  expires_at=utcnow() + timedelta(days=body.days), revoked=False, use_count=0)
    db.add(s)
    audit(db, "share.created", username=admin.username, ip=client_ip(request), commit=False,
          detail=f"{s.label}, {body.days} days")
    db.commit()
    # The token is shown once: only its hash is stored.
    return {**link_out(s), "token": token, "path": f"/share/{token}"}


@router.delete("/share-links/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_link(link_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    s = db.get(ShareLink, link_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Link not found")
    s.revoked = True
    audit(db, "share.revoked", username=admin.username, ip=client_ip(request), commit=False, detail=s.label)
    db.commit()
