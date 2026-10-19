"""Evidence collector (F6) and drift detection (F15).

Every check result becomes one insert-only evidence record with:
  * a UTC ISO-8601 timestamp,
  * a SHA-256 `content_hash` over all its fields (the hash itself excluded),
  * `prev_hash` = the content hash of the previous record, which chains all records
    together: editing, deleting or re-ordering any record breaks verification of
    every later record, not only the edited one.
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Check, Device, Evidence

GENESIS_HASH = "sha256:" + "0" * 64

# Fields covered by the hash, in a fixed order. Changing this list invalidates all
# previous hashes, so it is versioned.
HASH_VERSION = 1
HASHED_FIELDS = (
    "source", "device_id", "device_ip", "device_name", "check_id", "title", "standard_ref",
    "scan_run_id", "result", "observed_value", "expected_value", "raw_output", "collected_at",
    "previous_result", "drift", "prev_hash",
)

VALID_RESULTS = {"pass", "fail", "not_applicable", "error"}

_chain_lock = threading.Lock()


def utc_timestamp(dt: datetime | None = None) -> str:
    """Timezone-aware UTC timestamp formatted like 2026-11-20T09:14:03Z."""
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_hash(fields: dict) -> str:
    """Deterministic SHA-256 over the hashed fields (canonical JSON, sorted keys)."""
    payload = {k: fields.get(k) for k in HASHED_FIELDS}
    payload["_v"] = HASH_VERSION
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_fields(ev: Evidence) -> dict:
    return {k: getattr(ev, k) for k in HASHED_FIELDS}


def classify_drift(previous: str | None, current: str) -> str:
    if previous is None:
        return "new"
    if previous == current:
        return "unchanged"
    if previous == "pass" and current == "fail":
        return "pass_to_fail"
    if previous == "fail" and current == "pass":
        return "fail_to_pass"
    return "changed"


@dataclass
class EvidenceDraft:
    device: Device
    check: Check
    result: str
    observed_value: str | None = None
    expected_value: str | None = None
    raw_output: str | None = None


def _previous_result(db: Session, device_id: int, check_ref_id: int) -> str | None:
    return db.execute(
        select(Evidence.result)
        .where(Evidence.device_id == device_id, Evidence.check_ref_id == check_ref_id)
        .order_by(Evidence.id.desc())
        .limit(1)
    ).scalar_one_or_none()


def store_evidence(db: Session, drafts: list[EvidenceDraft], *, scan_run_id: int, source: str) -> list[Evidence]:
    """Insert a batch of evidence records, chained and hashed, and commit.

    The chain lock guarantees that two concurrent scans never pick the same prev_hash.
    """
    stored: list[Evidence] = []
    if not drafts:
        return stored
    with _chain_lock:
        last_hash = db.execute(
            select(Evidence.content_hash).order_by(Evidence.id.desc()).limit(1)
        ).scalar_one_or_none() or GENESIS_HASH
        collected_at = utc_timestamp()
        for d in drafts:
            if d.result not in VALID_RESULTS:
                raise ValueError(f"invalid result {d.result!r}")
            previous = _previous_result(db, d.device.id, d.check.id)
            ev = Evidence(
                source=source,
                device_id=d.device.id,
                device_ip=d.device.ip,
                device_name=d.device.display_name,
                check_ref_id=d.check.id,
                check_id=d.check.check_id,
                title=d.check.title,
                standard_ref=_standard_ref(d.check),
                scan_run_id=scan_run_id,
                result=d.result,
                observed_value=_clip(d.observed_value, 4000),
                expected_value=_clip(d.expected_value or d.check.expected_value, 1000),
                raw_output=_clip(d.raw_output, 20000),
                collected_at=collected_at,
                previous_result=previous,
                drift=classify_drift(previous, d.result),
                prev_hash=last_hash,
            )
            ev.content_hash = compute_hash(record_fields(ev))
            db.add(ev)
            db.flush()  # so the next draft sees this one as "previous"
            last_hash = ev.content_hash
            stored.append(ev)
        db.commit()
    return stored


def _standard_ref(check: Check) -> str | None:
    if check.standard_ref and check.standard_control:
        return f"{check.standard_ref} - {check.standard_control}"
    return check.standard_ref


def _clip(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    return value if len(value) <= limit else value[: limit - 15] + "...[truncated]"


def verify_record(ev: Evidence) -> bool:
    return compute_hash(record_fields(ev)) == ev.content_hash


def verify_chain(db: Session, batch_size: int = 1000) -> dict:
    """Walk every record in insertion order; report hash mismatches and broken links."""
    expected_prev = GENESIS_HASH
    total = 0
    bad_hash: list[int] = []
    broken_links: list[int] = []
    last_id = 0
    while True:
        rows = db.execute(
            select(Evidence).where(Evidence.id > last_id).order_by(Evidence.id).limit(batch_size)
        ).scalars().all()
        if not rows:
            break
        for ev in rows:
            total += 1
            if not verify_record(ev):
                bad_hash.append(ev.id)
            if ev.prev_hash != expected_prev:
                broken_links.append(ev.id)
            expected_prev = ev.content_hash
            last_id = ev.id
        db.expunge_all()
    return {
        "total_records": total,
        "valid": not bad_hash and not broken_links,
        "tampered_records": bad_hash[:100],
        "broken_links": broken_links[:100],
        "head_hash": expected_prev,
        "verified_at": utc_timestamp(),
    }
