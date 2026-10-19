"""Manual scan triggers (F13) and scan run status."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip, get_current_user, require_admin
from app.models import ScanRun, User
from app.schemas import ScanRequest, ScanRunOut
from app.services import scan_runner
from app.services.scanner.targets import TargetError

router = APIRouter(prefix="/api/scans", tags=["scans"])


def run_out(run: ScanRun) -> ScanRunOut:
    return ScanRunOut(
        id=run.id, kind=run.kind, target=run.target, status=run.status, triggered_by=run.triggered_by,
        started_at=run.started_at, finished_at=run.finished_at,
        summary=json.loads(run.summary) if run.summary else None, error=run.error,
    )


def _start(kind: str, target: str | None, user: User, request: Request, db: Session) -> ScanRunOut:
    try:
        run = scan_runner.start_scan(kind, target, triggered_by=user.username)
    except TargetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except scan_runner.ScanBusyError as exc:
        raise HTTPException(status_code=409, detail=f"A {kind} scan is already running (run {exc.run_id})") from None
    audit(db, f"scan.{kind}_started", username=user.username, detail=f"run {run.id} {target or ''}".strip(),
          ip=client_ip(request))
    return run_out(run)


@router.post("/network", response_model=ScanRunOut, status_code=status.HTTP_202_ACCEPTED)
def start_network_scan(body: ScanRequest, request: Request, user: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Start a discovery + port scan of a range. Returns immediately; poll GET /api/scans/{id}."""
    return _start("network", body.target, user, request, db)


@router.post("/wazuh", response_model=ScanRunOut, status_code=status.HTTP_202_ACCEPTED)
def start_wazuh_collection(request: Request, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Pull the latest Wazuh SCA results for every agent."""
    return _start("wazuh", None, user, request, db)


@router.get("", response_model=list[ScanRunOut])
def list_scans(limit: int = Query(50, ge=1, le=500), _: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    return [run_out(r) for r in db.scalars(select(ScanRun).order_by(ScanRun.id.desc()).limit(limit))]


@router.get("/{run_id}", response_model=ScanRunOut)
def get_scan(run_id: int, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    run = db.get(ScanRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return run_out(run)
