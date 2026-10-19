"""Settings, schedules (F14), alert tests (F16) and the audit log. Admin only."""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.config import get_settings
from app.db import get_db
from app.deps import client_ip, require_admin
from app.models import AuditLog, Schedule, User
from app.schemas import AlertTest, ScheduleIn, ScheduleOut
from app.services import alerts, scan_runner, scheduler, settings_store
from app.services.scanner.targets import TargetError, parse_target
from app.services.wazuh_client import WazuhClient, WazuhError

router = APIRouter(prefix="/api", tags=["administration"])


# ---------------------------------------------------------------- settings
@router.get("/settings")
def get_app_settings(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    s = get_settings()
    return {
        "values": settings_store.public_view(db),
        "secrets": [k for k, d in settings_store.DEFS.items() if d.kind == "secret"],
        "info": {
            "scan_ports": s.scan_ports, "scan_max_hosts": s.scan_max_hosts,
            "scan_allow_public": s.scan_allow_public, "ai_configured": bool(s.anthropic_api_key),
            "ai_model": s.ai_model, "jwt_expire_minutes": s.jwt_expire_minutes,
        },
    }


@router.put("/settings")
def put_app_settings(request: Request, values: dict = Body(...), admin: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    target = values.get("scan.default_target")
    if target:
        s = get_settings()
        try:
            parse_target(target, allow_public=s.scan_allow_public, max_hosts=s.scan_max_hosts)
        except TargetError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    try:
        changed = settings_store.update(db, values)
    except KeyError as exc:
        raise HTTPException(status_code=422, detail=f"Unknown setting {exc}") from None
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit(db, "settings.updated", username=admin.username, detail=", ".join(changed), ip=client_ip(request))
    return {"changed": changed, "values": settings_store.public_view(db)}


@router.post("/settings/test-alert")
def test_alert(body: AlertTest, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        alerts.send_test(db, body.channel)
    except alerts.AlertError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"ok": True}


@router.post("/settings/test-wazuh")
def test_wazuh(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        with WazuhClient(scan_runner.wazuh_config(db)) as wc:
            wc.authenticate()
            agents = wc.agents()
    except WazuhError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"ok": True, "agents": [{"id": a.get("id"), "name": a.get("name"), "ip": a.get("ip"),
                                    "status": a.get("status")} for a in agents]}


# ---------------------------------------------------------------- schedules
def _schedule_out(s: Schedule) -> ScheduleOut:
    return ScheduleOut(id=s.id, name=s.name, kind=s.kind, target=s.target, interval_minutes=s.interval_minutes,
                       enabled=s.enabled, last_run_at=s.last_run_at, next_run_at=scheduler.next_run(s.id))


def _validate_schedule(body: ScheduleIn) -> None:
    if body.kind == "network":
        s = get_settings()
        try:
            parse_target(body.target or "", allow_public=s.scan_allow_public, max_hosts=s.scan_max_hosts)
        except TargetError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    else:
        body.target = None


@router.get("/schedules", response_model=list[ScheduleOut])
def list_schedules(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return [_schedule_out(s) for s in db.scalars(select(Schedule).order_by(Schedule.id))]


@router.post("/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED)
def create_schedule(body: ScheduleIn, request: Request, admin: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    _validate_schedule(body)
    sch = Schedule(**body.model_dump())
    db.add(sch)
    db.commit()
    db.refresh(sch)
    scheduler.sync(sch)
    audit(db, "schedule.created", username=admin.username, detail=f"{sch.name} every {sch.interval_minutes} min",
          ip=client_ip(request))
    return _schedule_out(sch)


@router.put("/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(schedule_id: int, body: ScheduleIn, request: Request, admin: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    sch = db.get(Schedule, schedule_id)
    if sch is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    _validate_schedule(body)
    for k, v in body.model_dump().items():
        setattr(sch, k, v)
    db.commit()
    scheduler.sync(sch)
    audit(db, "schedule.updated", username=admin.username, detail=sch.name, ip=client_ip(request))
    return _schedule_out(sch)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: int, request: Request, admin: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    sch = db.get(Schedule, schedule_id)
    if sch is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    scheduler.remove(sch.id)
    db.delete(sch)
    db.commit()
    audit(db, "schedule.deleted", username=admin.username, detail=sch.name, ip=client_ip(request))


# ---------------------------------------------------------------- audit log
@router.get("/audit-log")
def audit_log(limit: int = Query(200, ge=1, le=1000), _: User = Depends(require_admin),
              db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()
    return [{"id": r.id, "at": r.at, "username": r.username, "action": r.action, "detail": r.detail,
             "client_ip": r.client_ip} for r in rows]
