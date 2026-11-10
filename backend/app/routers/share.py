"""Read-only auditor access through an expiring share link (no account needed).

The link token is the credential: it is random (256 bits), only its SHA-256 is stored,
it expires, it can be revoked, and every use is counted. An unknown, expired or revoked
token gets the same 404 so the endpoint does not reveal which links exist.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip
from app.models import ChainAnchor, Check, Device, Evidence, ShareLink, utcnow
from app.routers.evidence import _filtered, _lookup, _normalise_date, evidence_out
from app.routers.features import DISCLAIMER, anchor_out, token_hash
from app.routers.overview import posture_score
from app.schemas import EvidenceDetail, EvidencePage
from app.services import compliance, export, settings_store
from app.services.evidence import compute_hash, record_fields, verify_chain, verify_record
from app.services.queries import latest_evidence, result_counts

router = APIRouter(prefix="/api/share/{token}", tags=["auditor share"])

_NOT_FOUND = HTTPException(status_code=404, detail="This link is invalid, expired or revoked")


def share_link(token: str = Path(..., min_length=20, max_length=100), db: Session = Depends(get_db)) -> ShareLink:
    s = db.scalars(select(ShareLink).where(ShareLink.token_hash == token_hash(token))).first()
    if s is None or s.revoked or s.expires_at <= datetime.now(timezone.utc):
        raise _NOT_FOUND
    s.last_used_at = utcnow()
    s.use_count = (s.use_count or 0) + 1
    db.commit()
    return s


@router.get("")
def overview(request: Request, link: ShareLink = Depends(share_link), db: Session = Depends(get_db)):
    latest = latest_evidence(db)
    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}
    if link.use_count == 1:
        audit(db, "share.opened", username=f"share:{link.label}", ip=client_ip(request))
    return {
        "link": {"label": link.label, "expires_at": link.expires_at, "created_by": link.created_by},
        "organisation": settings_store.get_value(db, "org.name") or None,
        "posture": posture_score(latest, checks, devices),
        "checks": result_counts(latest),
        "devices": len(devices),
        "evidence_total": db.scalar(select(func.count()).select_from(Evidence)),
        "compliance": compliance.framework_scores(db, latest),
        "disclaimer": DISCLAIMER,
        "anchors": [anchor_out(a) for a in db.scalars(
            select(ChainAnchor).where(ChainAnchor.status == "ok").order_by(ChainAnchor.id.desc()).limit(10))],
    }


@router.get("/evidence", response_model=EvidencePage)
def evidence_list(
    date_from: str | None = Query(None, max_length=32),
    date_to: str | None = Query(None, max_length=32),
    result: Literal["pass", "fail", "not_applicable", "error"] | None = None,
    source: Literal["network", "wazuh_sca"] | None = None,
    q: str | None = Query(None, max_length=100),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _: ShareLink = Depends(share_link),
    db: Session = Depends(get_db),
):
    stmt = _filtered(date_from, date_to, None, result, source, None, None, q)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Evidence.id.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return EvidencePage(items=[evidence_out(e) for e in rows], total=total, page=page, page_size=page_size)


@router.get("/verify")
def verify(_: ShareLink = Depends(share_link), db: Session = Depends(get_db)):
    return verify_chain(db)


@router.get("/export")
def export_all(
    request: Request,
    format: Literal["csv", "pdf"] = "pdf",
    date_from: str | None = Query(None, max_length=32),
    date_to: str | None = Query(None, max_length=32),
    link: ShareLink = Depends(share_link),
    db: Session = Depends(get_db),
):
    rows = db.scalars(_filtered(date_from, date_to, None, None, None, None, None, None)
                      .order_by(Evidence.id).limit(20000)).all()
    audit(db, "evidence.exported", username=f"share:{link.label}", ip=client_ip(request),
          detail=f"{format}, {len(rows)} records (auditor link)")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if format == "csv":
        return Response(export.to_csv(rows), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="varys-evidence-{stamp}.csv"'})
    period = f"{_normalise_date(date_from, False) or 'beginning'} to {_normalise_date(date_to, True) or 'now'}"
    pdf = export.to_pdf(rows, period=period, filters="", chain=verify_chain(db),
                        generated_by=f"auditor link '{link.label}'")
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="varys-evidence-{stamp}.pdf"'})


@router.get("/evidence/{evidence_id}", response_model=EvidenceDetail)
def evidence_detail(evidence_id: str, _: ShareLink = Depends(share_link), db: Session = Depends(get_db)):
    e = _lookup(db, evidence_id)
    c = db.get(Check, e.check_ref_id)
    return EvidenceDetail(
        **evidence_out(e).model_dump(), raw_output=e.raw_output, hash_valid=verify_record(e),
        computed_hash=compute_hash(record_fields(e)), severity=c.severity if c else None,
        rationale=c.rationale if c else None, remediation=c.remediation if c else None,
    )
