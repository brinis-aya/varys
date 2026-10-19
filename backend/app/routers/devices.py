"""Devices (F10): list with status, and one page per device with ports, checks and history."""
from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models import Check, Device, Evidence, OpenPort, User
from app.routers.evidence import evidence_out
from app.schemas import DeviceOut, PortOut
from app.services.queries import latest_evidence, latest_evidence_ids
from app.services.scanner.risk_rules import classify_port, device_risk_level

router = APIRouter(prefix="/api/devices", tags=["devices"])


def latest_ports(db: Session, device_ids: list[int] | None = None) -> dict[int, list[OpenPort]]:
    """Open ports of each device at its most recent network scan."""
    # The last network scan of a device is the last run that produced network evidence for
    # it (a scan that found no open port leaves no OpenPort row, but still leaves evidence).
    last_run = (select(Evidence.device_id, func.max(Evidence.scan_run_id).label("run"))
                .where(Evidence.source == "network").group_by(Evidence.device_id))
    if device_ids is not None:
        last_run = last_run.where(Evidence.device_id.in_(device_ids))
    last_run = last_run.subquery()
    out: dict[int, list[OpenPort]] = defaultdict(list)
    for p in db.scalars(
        select(OpenPort).join(last_run, (OpenPort.device_id == last_run.c.device_id)
                              & (OpenPort.scan_run_id == last_run.c.run)).order_by(OpenPort.port)
    ):
        out[p.device_id].append(p)
    return out


def _device_out(d: Device, counts: dict, ports: list[OpenPort]) -> DeviceOut:
    out = DeviceOut.model_validate(d)
    out.passed = counts.get("pass", 0)
    out.failed = counts.get("fail", 0)
    out.open_ports = len(ports)
    out.risk_level = device_risk_level([p.port for p in ports])
    return out


@router.get("", response_model=list[DeviceOut])
def list_devices(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sub = latest_evidence_ids()
    counts: dict[int, dict[str, int]] = defaultdict(dict)
    for device_id, result, n in db.execute(
        select(Evidence.device_id, Evidence.result, func.count())
        .join(sub, Evidence.id == sub.c.id)
        .group_by(Evidence.device_id, Evidence.result)
    ):
        counts[device_id][result] = n
    ports = latest_ports(db)
    devices = db.scalars(select(Device).order_by(Device.ip)).all()
    return [_device_out(d, counts[d.id], ports.get(d.id, [])) for d in devices]


@router.get("/{device_id}")
def get_device(device_id: int, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    d = db.get(Device, device_id)
    if d is None:
        raise HTTPException(status_code=404, detail="Device not found")
    latest = latest_evidence(db, device_id=device_id)
    checks = {c.id: c for c in db.scalars(select(Check))}
    counts: dict[str, int] = defaultdict(int)
    for e in latest:
        counts[e.result] += 1
    ports = latest_ports(db, [device_id]).get(device_id, [])
    history = db.scalars(
        select(Evidence).where(Evidence.device_id == device_id).order_by(Evidence.id.desc()).limit(300)
    ).all()
    # Open ports per network scan of this device (empty list = scanned, nothing open).
    port_runs: dict[int, list[int]] = {}
    for run_id in db.scalars(
        select(Evidence.scan_run_id).where(Evidence.device_id == device_id, Evidence.source == "network")
        .distinct().order_by(Evidence.scan_run_id.desc()).limit(20)
    ):
        port_runs[run_id] = []
    if port_runs:
        for run_id, port in db.execute(
            select(OpenPort.scan_run_id, OpenPort.port)
            .where(OpenPort.device_id == device_id, OpenPort.scan_run_id.in_(list(port_runs)))
        ):
            port_runs[run_id].append(port)
    return {
        "device": _device_out(d, counts, ports),
        "ports": [PortOut.model_validate(p).model_copy(update={"risk": classify_port(p.port)}) for p in ports],
        "checks": [
            {**evidence_out(e).model_dump(), "severity": checks[e.check_ref_id].severity
             if e.check_ref_id in checks else None}
            for e in sorted(latest, key=lambda e: (e.result != "fail", e.check_id))
        ],
        "history": [evidence_out(e) for e in history],
        "port_history": [{"scan_run_id": r, "ports": sorted(p)} for r, p in port_runs.items()],
    }
