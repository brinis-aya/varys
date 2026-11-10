"""Weekly summary for managers: score and its change, what changed, what to fix first."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Check, Device, Evidence, Remediation
from app.services import alerts, settings_store
from app.services.evidence import utc_timestamp
from app.services.queries import latest_evidence


def build(db: Session, days: int = 7) -> dict:
    from app.routers.overview import posture_score  # avoid an import cycle

    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}
    now = datetime.now(timezone.utc)
    since = utc_timestamp(now - timedelta(days=days))
    score_now = posture_score(latest_evidence(db), checks, devices)["score"]
    score_before = posture_score(latest_evidence(db, until=since), checks, devices)["score"]
    changes = db.scalars(
        select(Evidence).where(Evidence.collected_at >= since,
                               Evidence.drift.in_(("pass_to_fail", "fail_to_pass")))
    ).all()
    new_fails = [e for e in changes if e.drift == "pass_to_fail"]
    fixed = [e for e in changes if e.drift == "fail_to_pass"]
    today = date.today().isoformat()
    from app.services.remediation import priority

    active = db.scalars(select(Remediation).where(Remediation.status.in_(("open", "in_progress")))).all()

    def prio(t: Remediation) -> float:
        c, d = checks.get(t.check_ref_id), devices.get(t.device_id)
        return priority(c.severity if c else "medium", d.criticality if d else "normal", t.due_date, t.status)

    top = sorted(active, key=prio, reverse=True)[:3]
    overdue = [t for t in active if t.due_date and t.due_date < today]
    return {
        "period_days": days,
        "score": score_now,
        "score_before": score_before,
        "score_change": (score_now - score_before) if score_now is not None and score_before is not None else None,
        "new_failures": len(new_fails),
        "fixed": len(fixed),
        "open_tickets": len(active),
        "overdue": len(overdue),
        "top": [{
            "id": t.id,
            "title": checks[t.check_ref_id].title if t.check_ref_id in checks else "?",
            "severity": checks[t.check_ref_id].severity if t.check_ref_id in checks else None,
            "device": devices[t.device_id].display_name if t.device_id in devices else "?",
            "criticality": devices[t.device_id].criticality if t.device_id in devices else None,
            "due_date": t.due_date, "owner": t.owner,
        } for t in top],
        "new_failure_list": [f"{e.device_name or e.device_ip}: {e.title}" for e in new_fails[:10]],
    }


def render(d: dict, org: str = "") -> tuple[str, str]:
    score = "n/a" if d["score"] is None else f"{d['score']}/100"
    change = ""
    if d["score_change"] is not None:
        change = f" ({'+' if d['score_change'] >= 0 else ''}{d['score_change']} in {d['period_days']} days)"
    who = f" - {org}" if org else ""
    subject = f"[Varys] Weekly security summary{who}: score {score}"
    lines = [
        f"Security score: {score}{change}",
        f"New problems this week: {d['new_failures']}   Fixed this week: {d['fixed']}",
        f"Open fixes: {d['open_tickets']}   Overdue: {d['overdue']}",
        "",
        "Fix these first:",
    ]
    if not d["top"]:
        lines.append("  nothing open - well done.")
    for i, t in enumerate(d["top"], 1):
        crit = f", {t['criticality']} asset" if t["criticality"] not in (None, "normal") else ""
        lines.append(f"  {i}. {t['title']} on {t['device']} ({t['severity']}{crit}), due {t['due_date'] or '-'}"
                     + (f", owner {t['owner']}" if t["owner"] else ""))
    if d["new_failure_list"]:
        lines += ["", "New problems:"] + [f"  - {x}" for x in d["new_failure_list"]]
    lines += ["", "Open Varys > Remediation for details and fix commands."]
    return subject, "\n".join(lines)


def send(db: Session) -> list[str]:
    """Send the digest on every enabled alert channel. Returns the channels used."""
    cfg = settings_store.get_all(db)
    channels = alerts.enabled_channels(cfg)
    if not channels:
        raise alerts.AlertError("enable e-mail or Telegram alerts first (Settings > Alerts)")
    subject, body = render(build(db), str(cfg.get("org.name") or ""))
    sent = []
    errors = []
    for ch in channels:
        try:
            if ch == "email":
                alerts.send_email(cfg, subject, body)
            else:
                alerts.send_telegram(cfg, subject + "\n\n" + body)
            sent.append(ch)
        except alerts.AlertError as exc:
            errors.append(f"{ch}: {exc}")
    if not sent:
        raise alerts.AlertError("; ".join(errors))
    return sent
