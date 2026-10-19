"""Alerts (F16): e-mail and Telegram notifications when a check goes from pass to fail."""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

import httpx
from sqlalchemy.orm import Session

from app.models import Alert, Evidence
from app.services import settings_store

log = logging.getLogger(__name__)


class AlertError(RuntimeError):
    pass


def send_email(cfg: dict, subject: str, body: str) -> None:
    host = cfg.get("smtp.host")
    to = [a.strip() for a in str(cfg.get("smtp.to") or "").split(",") if a.strip()]
    sender = cfg.get("smtp.from") or cfg.get("smtp.user")
    if not host or not to or not sender:
        raise AlertError("SMTP host, sender and recipient are required")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content(body)
    port = int(cfg.get("smtp.port") or 587)
    try:
        if port == 465:
            server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=20, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            if port != 465 and cfg.get("smtp.starttls"):
                server.starttls(context=ssl.create_default_context())
            if cfg.get("smtp.user") and cfg.get("smtp.password"):
                server.login(cfg["smtp.user"], cfg["smtp.password"])
            server.send_message(msg)
    except (OSError, smtplib.SMTPException) as exc:
        raise AlertError(f"e-mail failed: {exc.__class__.__name__}: {exc}") from None


def send_telegram(cfg: dict, text: str) -> None:
    token = cfg.get("telegram.bot_token")
    chat_id = cfg.get("telegram.chat_id")
    if not token or not chat_id:
        raise AlertError("Telegram bot token and chat id are required")
    try:
        r = httpx.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True},
            timeout=15,
        )
    except httpx.HTTPError as exc:
        raise AlertError(f"Telegram request failed: {exc.__class__.__name__}") from None
    if r.status_code != 200:
        # never echo the URL: it contains the bot token
        raise AlertError(f"Telegram API returned HTTP {r.status_code}")


def enabled_channels(cfg: dict) -> list[str]:
    ch = []
    if cfg.get("alerts.email.enabled"):
        ch.append("email")
    if cfg.get("alerts.telegram.enabled"):
        ch.append("telegram")
    return ch


def format_alert(regressions: list[Evidence]) -> tuple[str, str]:
    n = len(regressions)
    subject = f"[SentinelProof] {n} check{'s' if n > 1 else ''} changed from PASS to FAIL"
    lines = [subject, ""]
    for ev in regressions[:50]:
        lines.append(f"- {ev.device_name or ev.device_ip} ({ev.device_ip}): {ev.check_id} {ev.title}")
        if ev.observed_value:
            lines.append(f"    observed: {ev.observed_value[:200]}")
        lines.append(f"    evidence {ev.public_id} at {ev.collected_at}, hash {ev.content_hash[:23]}...")
    if n > 50:
        lines.append(f"... and {n - 50} more")
    return subject, "\n".join(lines)


def notify_regressions(db: Session, regressions: list[Evidence]) -> int:
    """Send one grouped message per channel and record one alert row per evidence."""
    if not regressions:
        return 0
    cfg = settings_store.get_all(db)
    channels = enabled_channels(cfg)
    if not channels:
        return 0
    subject, body = format_alert(regressions)
    sent = 0
    for ch in channels:
        error = None
        try:
            if ch == "email":
                send_email(cfg, subject, body)
            else:
                send_telegram(cfg, body)
            sent += 1
        except AlertError as exc:
            error = str(exc)
            log.warning("alert via %s failed: %s", ch, error)
        for ev in regressions:
            db.add(Alert(evidence_id=ev.id, channel=ch, status="failed" if error else "sent", error=error))
    db.commit()
    return sent


def send_test(db: Session, channel: str) -> None:
    cfg = settings_store.get_all(db)
    text = "SentinelProof test alert: the alert channel is configured correctly."
    if channel == "email":
        send_email(cfg, "[SentinelProof] Test alert", text)
    elif channel == "telegram":
        send_telegram(cfg, text)
    else:
        raise AlertError("unknown channel")
