"""Compliance view: latest check results rolled up into framework controls."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.data.compliance import FRAMEWORKS, controls_for
from app.models import Check, Device, Evidence, Remediation
from app.services.queries import latest_evidence
from app.services.remediation import CRITICALITY_WEIGHT, SEVERITY_WEIGHT


def _weight(check: Check | None, device: Device | None) -> float:
    sev = SEVERITY_WEIGHT.get(check.severity if check else "medium", 3) or 1
    return sev * CRITICALITY_WEIGHT.get(device.criticality if device else "normal", 1.0)


def framework_scores(db: Session, rows: list[Evidence], *, detail: bool = True) -> list[dict]:
    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}
    accepted = set()
    if detail:
        accepted = {(r.device_id, r.check_ref_id) for r in db.scalars(
            select(Remediation).where(Remediation.status == "accepted_risk"))}
    out = []
    for fw_id, fw in FRAMEWORKS.items():
        ctl = {cid: {"id": cid, "name": name, "passed": 0, "failed": 0, "accepted_risk": 0,
                     "w_total": 0.0, "w_pass": 0.0, "checks": set(), "failing": []}
               for cid, name in fw["controls"].items()}
        for e in rows:
            if e.result not in ("pass", "fail"):
                continue
            c = checks.get(e.check_ref_id)
            mapped = controls_for(e.check_id).get(fw_id, [])
            if not mapped:
                continue
            w = _weight(c, devices.get(e.device_id))
            for cid in mapped:
                k = ctl[cid]
                k["checks"].add(e.check_id)
                k["w_total"] += w
                if e.result == "pass":
                    k["passed"] += 1
                    k["w_pass"] += w
                else:
                    k["failed"] += 1
                    if (e.device_id, e.check_ref_id) in accepted:
                        k["accepted_risk"] += 1
                    if detail and len(k["failing"]) < 25:
                        k["failing"].append({"evidence_id": e.public_id, "check_id": e.check_id, "title": e.title,
                                             "device_id": e.device_id, "device": e.device_name or e.device_ip,
                                             "severity": c.severity if c else None})
        controls = []
        w_total = w_pass = 0.0
        for k in ctl.values():
            score = round(100 * k["w_pass"] / k["w_total"]) if k["w_total"] else None
            w_total += k["w_total"]
            w_pass += k["w_pass"]
            item = {"id": k["id"], "name": k["name"], "score": score, "passed": k["passed"],
                    "failed": k["failed"], "accepted_risk": k["accepted_risk"], "checks": sorted(k["checks"])}
            if detail:
                item["failing"] = k["failing"]
            controls.append(item)
        covered = [c for c in controls if c["score"] is not None]
        out.append({
            "id": fw_id, "name": fw["name"], "description": fw["description"],
            "score": round(100 * w_pass / w_total) if w_total else None,
            "controls_total": len(controls), "controls_covered": len(covered),
            "controls_met": sum(1 for c in covered if c["score"] == 100),
            "controls": controls,
        })
    return out


def trend(db: Session, days: int = 30, points: int = 10) -> list[dict]:
    """Framework scores at the end of past days (only days that have evidence)."""
    first = db.scalar(select(func.min(Evidence.collected_at)))
    if not first:
        return []
    today = datetime.now(timezone.utc).date()
    start = max(today - timedelta(days=days - 1),
                datetime.strptime(first[:10], "%Y-%m-%d").date())
    span = (today - start).days
    step = max(1, -(-span // max(1, points - 1))) if span else 1
    out = []
    d = start
    while True:
        until = f"{d.isoformat()}T23:59:59Z"
        rows = latest_evidence(db, until=until)
        scores = framework_scores(db, rows, detail=False)
        out.append({"date": d.isoformat(), **{f["id"]: f["score"] for f in scores}})
        if d >= today:
            break
        d = min(today, d + timedelta(days=step))
    return out
