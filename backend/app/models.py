"""ORM models. Mirrors the data model in section 6 of the cahier des charges."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


class UTCDateTime(TypeDecorator):
    """Stores UTC; always returns timezone-aware datetimes (SQLite drops the offset)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(timezone.utc)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Incremented on logout / password change / role change: invalidates all issued tokens.
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    type: Mapped[str] = mapped_column(String(32), default="unknown")  # server | workstation | network | unknown
    os: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="up")  # up | down
    wazuh_agent_id: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    wazuh_agent_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    wazuh_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    # Business context set by the admin: drives priorities, the posture score and alerts.
    criticality: Mapped[str] = mapped_column(String(16), default="normal", server_default="normal")
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tags: Mapped[str | None] = mapped_column(String(255), nullable=True)  # comma separated
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    ports: Mapped[list[OpenPort]] = relationship(back_populates="device")

    @property
    def display_name(self) -> str:
        # The agent name is chosen by the admin; a reverse-DNS name can be long or generic.
        return self.wazuh_agent_name or self.hostname or self.ip


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # network | wazuh
    target: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued | running | finished | failed
    triggered_by: Mapped[str] = mapped_column(String(64), default="manual")
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class OpenPort(Base):
    __tablename__ = "open_ports"

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), index=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    state: Mapped[str] = mapped_column(String(16), default="open")
    service: Mapped[str | None] = mapped_column(String(64), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)

    device: Mapped[Device] = relationship(back_populates="ports")


class Check(Base):
    """Catalogue of checks we run (network rules + Wazuh SCA checks)."""

    __tablename__ = "checks"

    id: Mapped[int] = mapped_column(primary_key=True)
    check_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    standard_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)  # e.g. "CIS Ubuntu 22.04 v2.0.0"
    standard_control: Mapped[str | None] = mapped_column(String(64), nullable=True)  # e.g. "5.2.7"
    severity: Mapped[str] = mapped_column(String(16), default="medium")  # low | medium | high | critical
    source: Mapped[str] = mapped_column(String(16))  # network | wazuh_sca
    platform: Mapped[str | None] = mapped_column(String(16), nullable=True)  # linux | windows | any
    expected_value: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fix_commands: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON {platform: commands}


class Evidence(Base):
    """Immutable proof record. Insert-only: updates and deletes are refused by the ORM,
    by database triggers and by the API."""

    __tablename__ = "evidence"
    __table_args__ = (Index("ix_evidence_device_check", "device_id", "check_ref_id", "id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(16))  # network | wazuh_sca
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), index=True)
    device_ip: Mapped[str] = mapped_column(String(45))
    device_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    check_ref_id: Mapped[int] = mapped_column(ForeignKey("checks.id"), index=True)
    check_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(255))
    standard_ref: Mapped[str | None] = mapped_column(String(160), nullable=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"), index=True)
    result: Mapped[str] = mapped_column(String(16), index=True)  # pass | fail | not_applicable | error
    observed_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    collected_at: Mapped[str] = mapped_column(String(20), index=True)  # ISO 8601 UTC, e.g. 2026-11-20T09:14:03Z
    previous_result: Mapped[str | None] = mapped_column(String(16), nullable=True)
    drift: Mapped[str] = mapped_column(String(16), default="new")  # new | unchanged | pass_to_fail | fail_to_pass | changed
    prev_hash: Mapped[str] = mapped_column(String(80))
    content_hash: Mapped[str] = mapped_column(String(80), unique=True)

    @property
    def public_id(self) -> str:
        return f"ev_{self.id:06d}"


class EvidenceImmutableError(RuntimeError):
    pass


@event.listens_for(Evidence, "before_update")
def _refuse_update(*_args):
    raise EvidenceImmutableError("Evidence records are immutable and cannot be updated")


@event.listens_for(Evidence, "before_delete")
def _refuse_delete(*_args):
    raise EvidenceImmutableError("Evidence records are immutable and cannot be deleted")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), index=True)
    channel: Mapped[str] = mapped_column(String(16))  # email | telegram
    status: Mapped[str] = mapped_column(String(16))  # sent | failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    sent_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class Schedule(Base):
    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # network | wazuh
    target: Mapped[str | None] = mapped_column(String(128), nullable=True)
    interval_minutes: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64))
    period_from: Mapped[str] = mapped_column(String(20))
    period_to: Mapped[str] = mapped_column(String(20))
    model: Mapped[str] = mapped_column(String(64))
    used_fallback: Mapped[bool] = mapped_column(Boolean, default=False)
    content: Mapped[str] = mapped_column(Text)
    input_summary: Mapped[str] = mapped_column(Text)  # the exact (sanitised) JSON sent to the model


class AuditLog(Base):
    """Who did what in the app (logins, user management, scans, settings)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)


class Remediation(Base):
    """Fix tracking for one failing (device, check) pair. Opened by a failing result, closed
    as `fixed` only by a later *passing* evidence record, which becomes the proof of the fix."""

    __tablename__ = "remediations"
    __table_args__ = (UniqueConstraint("device_id", "check_ref_id", name="uq_remediation_device_check"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), index=True)
    check_ref_id: Mapped[int] = mapped_column(ForeignKey("checks.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | in_progress | accepted_risk | fixed
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    due_date: Mapped[str | None] = mapped_column(String(10), nullable=True)  # YYYY-MM-DD
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_review_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    opened_evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    fixed_evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"), nullable=True)
    reopen_count: Mapped[int] = mapped_column(Integer, default=0)


class ShareLink(Base):
    """Read-only, expiring access for an external auditor. Only the SHA-256 of the token is stored."""

    __tablename__ = "share_links"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(128))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, default=0)


class ChainAnchor(Base):
    """A copy of the evidence chain head placed outside the app (timestamp authority, e-mail),
    so that even an administrator cannot later rewrite the history without it showing."""

    __tablename__ = "chain_anchors"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    head_hash: Mapped[str] = mapped_column(String(80))
    head_evidence_id: Mapped[int] = mapped_column(Integer)
    record_count: Mapped[int] = mapped_column(Integer)
    method: Mapped[str] = mapped_column(String(16))  # tsa | email
    status: Mapped[str] = mapped_column(String(16))  # ok | failed
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)  # TSA url / recipients / error
    token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # RFC 3161 response (DER)
    triggered_by: Mapped[str] = mapped_column(String(64), default="schedule")
