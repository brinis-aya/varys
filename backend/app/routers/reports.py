"""AI report (F17)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.config import get_settings
from app.db import get_db
from app.deps import client_ip, get_current_user, require_admin
from app.models import Report, User
from app.schemas import ReportOut, ReportRequest
from app.services import ai_report
from app.services.evidence import utc_timestamp

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/ai/status")
def ai_status(_: User = Depends(get_current_user)):
    s = get_settings()
    return {"configured": bool(s.anthropic_api_key), "model": s.ai_model}


@router.post("/ai", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_ai_report(body: ReportRequest, request: Request, user: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    period_from, period_to = utc_timestamp(now - timedelta(days=body.days)), utc_timestamp(now)
    data = ai_report.build_input(db, period_from, period_to)
    content, model, used_fallback = ai_report.generate(data)
    report = Report(created_by=user.username, period_from=period_from, period_to=period_to, model=model,
                    used_fallback=used_fallback, content=content, input_summary=json.dumps(data, indent=1))
    db.add(report)
    db.commit()
    db.refresh(report)
    audit(db, "report.generated", username=user.username, detail=f"report {report.id} model={model}",
          ip=client_ip(request))
    return report


@router.get("", response_model=list[ReportOut])
def list_reports(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.scalars(select(Report).order_by(Report.id.desc()).limit(50)).all()


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: int, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    r = db.get(Report, report_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return r
