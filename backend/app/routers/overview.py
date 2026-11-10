"""Dashboard summary (F9), network map (F20) and the check catalogue (F21)."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models import Check, Device, Evidence, Remediation, ScanRun, User
from app.routers.devices import latest_ports
from app.routers.evidence import evidence_out
from app.routers.scans import run_out
from app.schemas import CheckOut
from app.services.compliance import framework_scores
from app.services.queries import latest_evidence, result_counts
from app.services.remediation import CRITICALITY_WEIGHT, SEVERITY_WEIGHT
from app.services.scanner.risk_rules import SEVERITY_ORDER, device_risk_level, is_risky

router = APIRouter(prefix="/api", tags=["overview"])

def posture_score(latest: list[Evidence], checks: dict[int, Check], devices: dict[int, Device] | None = None) -> dict:
    """Severity-weighted share of passing checks (latest result per device and check).
    One critical failure hurts more than ten low ones; a failure on a critical asset counts
    three times as much as on a normal one."""
    total = passed = 0.0
    for e in latest:
        if e.result not in ("pass", "fail"):
            continue
        c = checks.get(e.check_ref_id)
        d = devices.get(e.device_id) if devices else None
        w = SEVERITY_WEIGHT.get(c.severity if c else "medium", 3) * CRITICALITY_WEIGHT.get(
            d.criticality if d else "normal", 1.0)
        total += w
        if e.result == "pass":
            passed += w
    if not total:
        return {"score": None, "grade": None}
    score = round(100 * passed / total)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {"score": score, "grade": grade}


def daily_trend(db: Session, days: int = 14) -> list[dict]:
    """Pass/fail counts of the evidence collected per day (UTC), last `days` days with data."""
    day = func.substr(Evidence.collected_at, 1, 10)
    rows = db.execute(
        select(day, Evidence.result, func.count()).where(Evidence.result.in_(("pass", "fail")))
        .group_by(day, Evidence.result).order_by(day.desc())
    ).all()
    by_day: dict[str, dict] = {}
    for d, result, n in rows:
        by_day.setdefault(d, {"date": d, "pass": 0, "fail": 0})[result] = n
    out = sorted(by_day.values(), key=lambda r: r["date"])[-days:]
    for r in out:
        r["rate"] = round(100 * r["pass"] / max(1, r["pass"] + r["fail"]))
    return out


@router.get("/summary")
def summary(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    devices = db.scalars(select(Device)).all()
    latest = latest_evidence(db)
    checks = {c.id: c for c in db.scalars(select(Check))}
    ports = latest_ports(db)
    by_source = defaultdict(lambda: {"pass": 0, "fail": 0, "not_applicable": 0, "error": 0})
    for e in latest:
        by_source[e.source][e.result] += 1
    dev_by_id = {d.id: d for d in devices}
    failing = sorted(
        (e for e in latest if e.result == "fail"),
        key=lambda e: (-SEVERITY_ORDER.get(checks[e.check_ref_id].severity if e.check_ref_id in checks else "medium", 2)
                       * CRITICALITY_WEIGHT.get(dev_by_id[e.device_id].criticality if e.device_id in dev_by_id
                                                else "normal", 1.0),
                       e.device_ip),
    )
    today = datetime.now(timezone.utc).date().isoformat()
    tickets = db.scalars(select(Remediation)).all()
    last_runs = {}
    for kind in ("network", "wazuh"):
        r = db.scalars(select(ScanRun).where(ScanRun.kind == kind).order_by(ScanRun.id.desc()).limit(1)).first()
        last_runs[kind] = run_out(r) if r else None
    last_finished = db.scalar(select(func.max(ScanRun.finished_at)).where(ScanRun.status == "finished"))
    drift_events = db.scalars(
        select(Evidence).where(Evidence.drift.in_(("pass_to_fail", "fail_to_pass")))
        .order_by(Evidence.id.desc()).limit(10)
    ).all()
    risky_ports = sum(1 for plist in ports.values() for p in plist if is_risky(p.port))
    return {
        "devices": {
            "total": len(devices),
            "up": sum(1 for d in devices if d.status == "up"),
            "down": sum(1 for d in devices if d.status == "down"),
            "wazuh_agents": sum(1 for d in devices if d.wazuh_agent_id),
            "at_risk": sum(1 for d in devices if device_risk_level([p.port for p in ports.get(d.id, [])])
                           in ("high", "critical")),
        },
        "checks": result_counts(latest),
        "by_source": by_source,
        "risky_ports": risky_ports,
        "evidence_total": db.scalar(select(func.count()).select_from(Evidence)),
        "last_scan_at": last_finished,
        "last_runs": last_runs,
        "posture": posture_score(latest, checks, dev_by_id),
        "remediation": {
            "open": sum(1 for t in tickets if t.status in ("open", "in_progress")),
            "overdue": sum(1 for t in tickets if t.status in ("open", "in_progress") and t.due_date
                           and t.due_date < today),
            "accepted_risk": sum(1 for t in tickets if t.status == "accepted_risk"),
            "fixed": sum(1 for t in tickets if t.status == "fixed"),
        },
        "compliance": [{"id": f["id"], "name": f["name"], "score": f["score"]}
                       for f in framework_scores(db, latest, detail=False)],
        "trend": daily_trend(db),
        "chain": [
            {"id": e.public_id, "result": e.result, "check_id": e.check_id, "device": e.device_name,
             "content_hash": e.content_hash, "prev_hash": e.prev_hash, "collected_at": e.collected_at}
            for e in reversed(db.scalars(select(Evidence).order_by(Evidence.id.desc()).limit(14)).all())
        ],
        "top_failures": [
            {**evidence_out(e).model_dump(),
             "severity": checks[e.check_ref_id].severity if e.check_ref_id in checks else None}
            for e in failing[:10]
        ],
        "recent_drift": [evidence_out(e) for e in drift_events],
    }


@router.get("/network/map")
def network_map(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Nodes (devices) grouped by /24 subnet, for the interactive map."""
    devices = db.scalars(select(Device).order_by(Device.ip)).all()
    ports = latest_ports(db)
    fails = defaultdict(int)
    for e in latest_evidence(db):
        if e.result == "fail":
            fails[e.device_id] += 1
    subnets: dict[str, list[dict]] = defaultdict(list)
    for d in devices:
        try:
            subnet = str(ipaddress.ip_network(f"{d.ip}/24", strict=False))
        except ValueError:
            subnet = "wazuh agents (no IP)"
        plist = [p.port for p in ports.get(d.id, [])]
        subnets[subnet].append({
            "id": d.id, "ip": d.ip, "name": d.display_name, "type": d.type, "status": d.status, "os": d.os,
            "criticality": d.criticality,
            "ports": plist, "risk": device_risk_level(plist), "failed": fails[d.id],
            "wazuh": bool(d.wazuh_agent_id),
        })
    return {"subnets": [{"subnet": s, "devices": devs} for s, devs in sorted(subnets.items())]}


@router.get("/checks", response_model=list[CheckOut])
def list_checks(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from app.data.compliance import FRAMEWORKS, controls_for

    out = []
    for c in db.scalars(select(Check).order_by(Check.source, Check.check_id)):
        item = CheckOut.model_validate(c)
        item.frameworks = {FRAMEWORKS[f]["name"]: ids for f, ids in controls_for(c.check_id).items()} or None
        out.append(item)
    return out
