"""Pydantic request/response models. All user input is validated here (types, lengths, formats)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")


def _check_password(v: str) -> str:
    if len(v) < 10:
        raise ValueError("password must be at least 10 characters")
    if len(v.encode("utf-8")) > 72:
        raise ValueError("password must be at most 72 bytes")
    if not (re.search(r"[A-Za-z]", v) and re.search(r"[0-9]", v)):
        raise ValueError("password must contain letters and digits")
    return v


class SetupStatus(BaseModel):
    admin_exists: bool


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class NewAdmin(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def _username(cls, v: str) -> str:
        if not USERNAME_RE.match(v):
            raise ValueError("username: 3-64 characters, letters, digits, '.', '_' or '-'")
        return v

    @field_validator("password")
    @classmethod
    def _password(cls, v: str) -> str:
        return _check_password(v)


class NewUser(NewAdmin):
    role: Literal["admin", "viewer"] = "viewer"


class UserUpdate(BaseModel):
    role: Literal["admin", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = None

    @field_validator("password")
    @classmethod
    def _password(cls, v: str | None) -> str | None:
        return None if v is None else _check_password(v)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def _password(cls, v: str) -> str:
        return _check_password(v)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: "UserOut"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class PortOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    port: int
    protocol: str
    service: str | None
    product: str | None
    version: str | None
    risk: str = "info"


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ip: str
    mac: str | None
    vendor: str | None
    hostname: str | None
    type: str
    os: str | None
    status: str
    wazuh_agent_id: str | None
    wazuh_agent_name: str | None
    wazuh_status: str | None
    first_seen: datetime
    last_seen: datetime
    passed: int = 0
    failed: int = 0
    risk_level: str = "info"
    open_ports: int = 0
    criticality: str = "normal"
    owner: str | None = None
    tags: str | None = None
    notes: str | None = None
    vulns: int = 0


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    db_id: int
    source: str
    device_id: int
    device_ip: str
    device_name: str | None
    check_id: str
    title: str
    standard_ref: str | None
    scan_run_id: int
    result: str
    observed_value: str | None
    expected_value: str | None
    collected_at: str
    previous_result: str | None
    drift: str
    prev_hash: str
    content_hash: str


class EvidenceDetail(EvidenceOut):
    raw_output: str | None
    hash_valid: bool
    computed_hash: str
    severity: str | None = None
    rationale: str | None = None
    remediation: str | None = None
    fix_commands: dict | None = None


class EvidencePage(BaseModel):
    items: list[EvidenceOut]
    total: int
    page: int
    page_size: int


class ScanRequest(BaseModel):
    target: str = Field(min_length=7, max_length=43, examples=["192.168.56.0/24"])


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    target: str | None
    status: str
    triggered_by: str
    started_at: datetime
    finished_at: datetime | None
    summary: dict | None = None
    error: str | None


class CheckOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    check_id: str
    title: str
    description: str | None
    rationale: str | None
    remediation: str | None
    standard_ref: str | None
    standard_control: str | None
    severity: str
    source: str
    platform: str | None
    expected_value: str | None
    fix_commands: dict | None = None
    frameworks: dict | None = None

    @field_validator("fix_commands", mode="before")
    @classmethod
    def _parse_fix(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    kind: Literal["network", "wazuh"]
    target: str | None = Field(default=None, max_length=43)
    interval_minutes: int = Field(ge=5, le=60 * 24 * 31)
    enabled: bool = True


class ScheduleOut(ScheduleIn):
    model_config = ConfigDict(from_attributes=True)
    id: int
    last_run_at: datetime | None
    next_run_at: datetime | None = None


class ReportRequest(BaseModel):
    days: int = Field(default=30, ge=1, le=366)


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    created_at: datetime
    created_by: str
    period_from: str
    period_to: str
    model: str
    used_fallback: bool
    content: str
    input_summary: str


class AlertTest(BaseModel):
    channel: Literal["email", "telegram"]


Token.model_rebuild()
