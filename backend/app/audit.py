"""Small helper to record user actions in the audit log."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import AuditLog


def audit(db: Session, action: str, *, username: str | None = None, detail: str | None = None,
          ip: str | None = None, commit: bool = True) -> None:
    db.add(AuditLog(action=action, username=username, detail=(detail or "")[:2000] or None, client_ip=ip))
    if commit:
        db.commit()
