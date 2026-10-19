"""Scheduled re-checks (F14) with APScheduler. One job per enabled schedule row;
`max_instances=1` plus the duplicate guard in start_scan prevent overlapping runs."""
from __future__ import annotations

import logging

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Schedule, utcnow
from app.services import scan_runner

log = logging.getLogger(__name__)

_scheduler: BackgroundScheduler | None = None


def _job_id(schedule_id: int) -> str:
    return f"schedule-{schedule_id}"


def _run_schedule(schedule_id: int) -> None:
    with SessionLocal() as db:
        sch = db.get(Schedule, schedule_id)
        if sch is None or not sch.enabled:
            return
        try:
            scan_runner.start_scan(sch.kind, sch.target, triggered_by=f"schedule:{sch.name}")
        except scan_runner.ScanBusyError as exc:
            log.info("schedule %s skipped: %s", sch.name, exc)
        except Exception:  # noqa: BLE001
            log.exception("schedule %s could not start", sch.name)
        sch.last_run_at = utcnow()
        db.commit()


def start() -> None:
    global _scheduler
    if _scheduler is not None:
        return
    _scheduler = BackgroundScheduler(timezone="UTC", job_defaults={"coalesce": True, "max_instances": 1})
    _scheduler.start()
    with SessionLocal() as db:
        for sch in db.scalars(select(Schedule)):
            sync(sch)
    log.info("scheduler started")


def shutdown() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None


def sync(sch: Schedule) -> None:
    """Create, update or remove the job of one schedule row."""
    if _scheduler is None:
        return
    job_id = _job_id(sch.id)
    if _scheduler.get_job(job_id):
        _scheduler.remove_job(job_id)
    if sch.enabled:
        _scheduler.add_job(_run_schedule, IntervalTrigger(minutes=sch.interval_minutes), id=job_id,
                           args=[sch.id], replace_existing=True)


def remove(schedule_id: int) -> None:
    if _scheduler is not None and _scheduler.get_job(_job_id(schedule_id)):
        _scheduler.remove_job(_job_id(schedule_id))


def next_run(schedule_id: int):
    if _scheduler is None:
        return None
    job = _scheduler.get_job(_job_id(schedule_id))
    return job.next_run_time if job else None
