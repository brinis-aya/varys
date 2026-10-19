"""Shared read queries (latest result per device and check, counts)."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Evidence


def latest_evidence_ids(device_id: int | None = None, until: str | None = None):
    """Subquery: id of the most recent evidence for every (device, check) pair."""
    q = select(func.max(Evidence.id).label("id")).group_by(Evidence.device_id, Evidence.check_ref_id)
    if device_id is not None:
        q = q.where(Evidence.device_id == device_id)
    if until is not None:
        q = q.where(Evidence.collected_at <= until)
    return q.subquery()


def latest_evidence(db: Session, device_id: int | None = None, until: str | None = None) -> list[Evidence]:
    sub = latest_evidence_ids(device_id, until)
    return list(db.scalars(select(Evidence).join(sub, Evidence.id == sub.c.id).order_by(Evidence.device_id,
                                                                                        Evidence.check_id)))


def result_counts(rows: list[Evidence]) -> dict[str, int]:
    out = {"pass": 0, "fail": 0, "not_applicable": 0, "error": 0}
    for e in rows:
        out[e.result] = out.get(e.result, 0) + 1
    return out
