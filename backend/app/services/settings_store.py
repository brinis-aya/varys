"""Runtime settings editable by the admin (stored in app_settings), with .env defaults.

Secret values are never returned by the API: they are reported as set/unset only.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AppSetting


@dataclass(frozen=True)
class SettingDef:
    key: str
    kind: str  # str | int | bool | secret
    env_attr: str | None = None
    default: object = ""


DEFS: dict[str, SettingDef] = {d.key: d for d in [
    SettingDef("scan.default_target", "str", default=""),
    SettingDef("scan.ssh_allowed_hosts", "str", "ssh_allowed_hosts"),
    SettingDef("wazuh.url", "str", "wazuh_url"),
    SettingDef("wazuh.user", "str", "wazuh_user"),
    SettingDef("wazuh.password", "secret", "wazuh_password"),
    SettingDef("wazuh.verify_ssl", "bool", "wazuh_verify_ssl"),
    SettingDef("alerts.email.enabled", "bool", default=False),
    SettingDef("smtp.host", "str", "smtp_host"),
    SettingDef("smtp.port", "int", "smtp_port"),
    SettingDef("smtp.user", "str", "smtp_user"),
    SettingDef("smtp.password", "secret", "smtp_password"),
    SettingDef("smtp.from", "str", "smtp_from"),
    SettingDef("smtp.to", "str", "smtp_to"),
    SettingDef("smtp.starttls", "bool", "smtp_starttls"),
    SettingDef("alerts.telegram.enabled", "bool", default=False),
    SettingDef("telegram.bot_token", "secret", "telegram_bot_token"),
    SettingDef("telegram.chat_id", "str", "telegram_chat_id"),
    SettingDef("org.name", "str", default=""),
    SettingDef("digest.enabled", "bool", default=False),
    SettingDef("anchor.enabled", "bool", default=False),
    SettingDef("anchor.tsa", "bool", default=True),
    SettingDef("anchor.tsa_url", "str", default="https://freetsa.org/tsr"),
    SettingDef("anchor.email", "bool", default=False),
    SettingDef("agents.version", "str", default="4.9.2-1"),
]}


def _default(d: SettingDef):
    if d.env_attr:
        return getattr(get_settings(), d.env_attr)
    return d.default


def _coerce(d: SettingDef, raw: str):
    if d.kind == "bool":
        return raw.lower() in ("1", "true", "yes", "on")
    if d.kind == "int":
        return int(raw)
    return raw


def get_value(db: Session, key: str):
    d = DEFS[key]
    row = db.get(AppSetting, key)
    if row is None:
        return _default(d)
    return _coerce(d, row.value)


def get_all(db: Session) -> dict:
    return {k: get_value(db, k) for k in DEFS}


def public_view(db: Session) -> dict:
    """Settings for the UI: secrets replaced by a boolean 'is set'."""
    out = {}
    for k, d in DEFS.items():
        v = get_value(db, k)
        out[k] = bool(v) if d.kind == "secret" else v
    return out


def update(db: Session, values: dict) -> list[str]:
    changed = []
    for key, value in values.items():
        d = DEFS.get(key)
        if d is None:
            raise KeyError(key)
        if d.kind == "secret" and (value is None or value == ""):
            continue  # empty secret field in the UI means "keep the current one"
        if d.kind == "bool":
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be a boolean")
            raw = "true" if value else "false"
        elif d.kind == "int":
            raw = str(int(value))
        else:
            raw = str(value).strip()
            if len(raw) > 2000:
                raise ValueError(f"{key} is too long")
        row = db.get(AppSetting, key)
        if row is None:
            db.add(AppSetting(key=key, value=raw))
        else:
            row.value = raw
        changed.append(key)
    db.commit()
    return changed
