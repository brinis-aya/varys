"""Evidence browser (F7), verification and export (F8). Records are read-only."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip, get_current_user
from app.models import Check, Evidence, User
from app.schemas import EvidenceDetail, EvidenceOut, EvidencePage
from app.services import export
from app.services.evidence import compute_hash, record_fields, utc_timestamp, verify_chain, verify_record

router = APIRouter(prefix="/api/evidence", tags=["evidence"])

IMMUTABLE = "Evidence records are immutable: they cannot be modified or deleted"


def evidence_out(e: Evidence) -> EvidenceOut:
    return EvidenceOut(
        id=e.public_id, db_id=e.id, source=e.source, device_id=e.device_id, device_ip=e.device_ip,
        device_name=e.device_name, check_id=e.check_id, title=e.title, standard_ref=e.standard_ref,
        scan_run_id=e.scan_run_id, result=e.result, observed_value=e.observed_value,
        expected_value=e.expected_value, collected_at=e.collected_at, previous_result=e.previous_result,
        drift=e.drift, prev_hash=e.prev_hash, content_hash=e.content_hash,
    )


def _normalise_date(value: str | None, end: bool) -> str | None:
    """Accept YYYY-MM-DD or full ISO timestamps; return the stored format (UTC, Z)."""
    if not value:
        return None
    try:
        if len(value) == 10:
            d = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end:
                d = d + timedelta(days=1) - timedelta(seconds=1)
        else:
            d = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Invalid date: {value!r}") from None
    return utc_timestamp(d)


def _filtered(date_from, date_to, device_id, result, source, check_id, drift, q, scan_run_id=None):
    stmt = select(Evidence)
    if scan_run_id is not None:
        stmt = stmt.where(Evidence.scan_run_id == scan_run_id)
    if date_from:
        stmt = stmt.where(Evidence.collected_at >= _normalise_date(date_from, end=False))
    if date_to:
        stmt = stmt.where(Evidence.collected_at <= _normalise_date(date_to, end=True))
    if device_id is not None:
        stmt = stmt.where(Evidence.device_id == device_id)
    if result:
        stmt = stmt.where(Evidence.result == result)
    if source:
        stmt = stmt.where(Evidence.source == source)
    if check_id:
        stmt = stmt.where(Evidence.check_id == check_id)
    if drift:
        stmt = stmt.where(Evidence.drift == drift)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Evidence.title.ilike(like), Evidence.device_name.ilike(like),
                              Evidence.device_ip.ilike(like), Evidence.check_id.ilike(like)))
    return stmt


Result = Literal["pass", "fail", "not_applicable", "error"]
Source = Literal["network", "wazuh_sca"]
Drift = Literal["new", "unchanged", "pass_to_fail", "fail_to_pass", "changed"]


@router.get("", response_model=EvidencePage)
def list_evidence(
    date_from: str | None = Query(None, max_length=32),
    date_to: str | None = Query(None, max_length=32),
    device_id: int | None = None,
    result: Result | None = None,
    source: Source | None = None,
    check_id: str | None = Query(None, max_length=64),
    drift: Drift | None = None,
    q: str | None = Query(None, max_length=100),
    scan_run_id: int | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = _filtered(date_from, date_to, device_id, result, source, check_id, drift, q, scan_run_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Evidence.id.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return EvidencePage(items=[evidence_out(e) for e in rows], total=total, page=page, page_size=page_size)


@router.get("/verify")
def verify_all(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Recompute every record hash and check the hash chain from the first record."""
    return verify_chain(db)


@router.get("/export")
def export_evidence(
    request: Request,
    format: Literal["csv", "pdf"] = "csv",
    days: int | None = Query(None, ge=1, le=3660),
    date_from: str | None = Query(None, max_length=32),
    date_to: str | None = Query(None, max_length=32),
    device_id: int | None = None,
    result: Result | None = None,
    source: Source | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if days and not date_from:
        date_from = utc_timestamp(datetime.now(timezone.utc) - timedelta(days=days))
    stmt = _filtered(date_from, date_to, device_id, result, source, None, None, None)
    rows = db.scalars(stmt.order_by(Evidence.id).limit(20000)).all()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    audit(db, "evidence.exported", username=user.username, ip=client_ip(request),
          detail=f"{format}, {len(rows)} records, from={date_from} to={date_to}")
    if format == "csv":
        return Response(export.to_csv(rows), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="varys-evidence-{stamp}.csv"'})
    filters = ", ".join(f"{k}={v}" for k, v in
                        {"device_id": device_id, "result": result, "source": source}.items() if v is not None)
    period = f"{_normalise_date(date_from, False) or 'beginning'} to {_normalise_date(date_to, True) or 'now'}"
    pdf = export.to_pdf(rows, period=period, filters=filters, chain=verify_chain(db), generated_by=user.username)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="varys-evidence-{stamp}.pdf"'})


def _lookup(db: Session, evidence_id: str) -> Evidence:
    raw = evidence_id[3:] if evidence_id.startswith("ev_") else evidence_id
    if not raw.isdigit():
        raise HTTPException(status_code=404, detail="Evidence not found")
    e = db.get(Evidence, int(raw))
    if e is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return e


@router.get("/{evidence_id}", response_model=EvidenceDetail)
def get_evidence(evidence_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """One record with its hash and an integrity check (`hash_valid`)."""
    e = _lookup(db, evidence_id)
    c = db.get(Check, e.check_ref_id)
    return EvidenceDetail(
        **evidence_out(e).model_dump(), raw_output=e.raw_output, hash_valid=verify_record(e),
        computed_hash=compute_hash(record_fields(e)), severity=c.severity if c else None,
        rationale=c.rationale if c else None, remediation=c.remediation if c else None,
        fix_commands=json.loads(c.fix_commands) if c is not None and c.fix_commands else None,
    )


@router.api_route("/{evidence_id}", methods=["PUT", "PATCH", "DELETE"], include_in_schema=True,
                  status_code=405, summary="Refused: evidence is immutable")
def refuse_modification(evidence_id: str, _: User = Depends(get_current_user)):
    raise HTTPException(status_code=405, detail=IMMUTABLE, headers={"Allow": "GET"})


@router.api_route("", methods=["PUT", "PATCH", "DELETE"], include_in_schema=False)
def refuse_bulk_modification(_: User = Depends(get_current_user)):
    raise HTTPException(status_code=405, detail=IMMUTABLE, headers={"Allow": "GET"})
