"""Remediation tracking: every failing (device, check) pair gets a fix ticket.

Lifecycle, driven by evidence (people cannot mark a ticket fixed by hand):
  * a FAIL result opens a ticket (or re-opens a `fixed` one: regression),
  * a later PASS result closes it as `fixed`; that passing evidence record is the proof,
  * people can set owner, due date, `in_progress`, or `accepted_risk` (with a reason).
"""
from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Check, Device, Evidence, Remediation, utcnow
from app.services.queries import latest_evidence

ACTIVE = ("open", "in_progress", "accepted_risk")
STATUSES = ("open", "in_progress", "accepted_risk", "fixed")
SETTABLE = ("open", "in_progress", "accepted_risk")

SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
CRITICALITY_WEIGHT = {"low": 0.5, "normal": 1.0, "high": 2.0, "critical": 3.0}
CRITICALITIES = tuple(CRITICALITY_WEIGHT)

# Days allowed to fix, by check severity; halved for high/critical assets.
SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 90, "info": 180}


def due_date_for(severity: str, criticality: str, start: date | None = None) -> str:
    days = SLA_DAYS.get(severity, 30)
    if criticality in ("high", "critical"):
        days = max(1, days // 2)
    return ((start or date.today()) + timedelta(days=days)).isoformat()


def priority(severity: str, criticality: str, due: str | None, status: str) -> float:
    """Higher = fix first. Severity x asset importance, boosted when overdue."""
    p = SEVERITY_WEIGHT.get(severity, 3) * CRITICALITY_WEIGHT.get(criticality, 1.0)
    if status in ("open", "in_progress") and due and due < date.today().isoformat():
        p *= 1.5
    if status == "accepted_risk":
        p *= 0.1
    return round(p, 1)


def sync(db: Session, rows: list[Evidence], *, commit: bool = True) -> dict:
    """Update tickets from new evidence. Returns counters (opened, reopened, fixed)."""
    stats = {"opened": 0, "reopened": 0, "fixed": 0}
    relevant = [e for e in rows if e.result in ("pass", "fail")]
    if not relevant:
        return stats
    pairs = {(e.device_id, e.check_ref_id) for e in relevant}
    existing = {
        (r.device_id, r.check_ref_id): r
        for r in db.scalars(select(Remediation).where(
            Remediation.device_id.in_({p[0] for p in pairs}),
            Remediation.check_ref_id.in_({p[1] for p in pairs})))
    }
    checks = {c.id: c for c in db.scalars(select(Check).where(Check.id.in_({p[1] for p in pairs})))}
    devices = {d.id: d for d in db.scalars(select(Device).where(Device.id.in_({p[0] for p in pairs})))}
    now = utcnow()
    for e in sorted(relevant, key=lambda e: e.id):
        key = (e.device_id, e.check_ref_id)
        t = existing.get(key)
        if e.result == "fail":
            if t is None:
                c, d = checks.get(e.check_ref_id), devices.get(e.device_id)
                t = Remediation(
                    device_id=e.device_id, check_ref_id=e.check_ref_id, status="open",
                    due_date=due_date_for(c.severity if c else "medium", d.criticality if d else "normal"),
                    owner=d.owner if d else None, opened_at=now, opened_evidence_id=e.id, updated_at=now,
                    updated_by="varys", reopen_count=0,
                )
                db.add(t)
                existing[key] = t
                stats["opened"] += 1
            elif t.status == "fixed":
                c, d = checks.get(e.check_ref_id), devices.get(e.device_id)
                t.status = "open"
                t.reopen_count = (t.reopen_count or 0) + 1
                t.opened_at, t.opened_evidence_id, t.updated_at, t.updated_by = now, e.id, now, "varys"
                t.fixed_at = t.fixed_evidence_id = None
                t.due_date = due_date_for(c.severity if c else "medium", d.criticality if d else "normal")
                stats["reopened"] += 1
        elif t is not None and t.status in ACTIVE:
            t.status = "fixed"
            t.fixed_at, t.fixed_evidence_id, t.updated_at, t.updated_by = now, e.id, now, "varys"
            stats["fixed"] += 1
    if commit:
        db.commit()
    else:
        db.flush()
    return stats


def backfill(db: Session) -> int:
    """Create tickets for current failures (first start after the upgrade). Idempotent."""
    if db.scalar(select(Remediation.id).limit(1)) is not None:
        return 0
    rows = latest_evidence(db)
    return sync(db, rows)["opened"]
