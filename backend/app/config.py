"""Application settings, loaded from environment variables (and an optional .env file).

Nothing secret is hard-coded here. If SECRET_KEY is not provided, a random key is
generated once and stored in the data directory with owner-only permissions, so a
fresh `docker compose up` works without manual steps while still never shipping a
key inside the code.
"""
from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SentinelProof"
    data_dir: Path = Path("./data")
    database_url: str = ""  # default: sqlite file inside data_dir

    secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    # Comma separated list of origins allowed to call the API from a browser.
    cors_origins: str = "https://localhost:8443,http://localhost:5173"

    # Login throttling: max failures per (client ip, username) inside the window.
    login_max_failures: int = 5
    login_window_seconds: int = 900

    # Scanner
    nmap_path: str = "nmap"
    scan_allow_public: bool = False  # refuse non-private ranges unless explicitly allowed
    scan_max_hosts: int = 1024  # /22 by default
    scan_ports: str = "21,22,23,25,53,80,110,111,135,139,143,443,445,1433,1521,2375,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017"
    scan_host_timeout: int = 90  # seconds per host
    scan_service_detection: bool = True
    ssh_allowed_hosts: str = ""  # IPs where SSH is expected; others are flagged

    # Wazuh API
    wazuh_url: str = ""
    wazuh_user: str = ""
    wazuh_password: str = ""
    wazuh_verify_ssl: bool = False
    wazuh_import_all: bool = False  # True: store evidence for every SCA check, not only our catalogue
    wazuh_include_manager: bool = False  # agent 000

    # AI report (Claude)
    anthropic_api_key: str = ""
    ai_model: str = "claude-opus-5-5"
    ai_timeout_seconds: float = 60.0
    # Free local model (Ollama). Empty URL disables it. With the compose "ai" profile:
    # OLLAMA_URL=http://ollama:11434
    ollama_url: str = ""
    ollama_model: str = "qwen2.5:3b"
    ollama_timeout_seconds: float = 240.0

    # Alerts (defaults; can be overridden from the Settings page)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_starttls: bool = True
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    enable_scheduler: bool = True

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'sentinelproof.db').as_posix()}"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def ssh_allowed_host_list(self) -> set[str]:
        return {h.strip() for h in self.ssh_allowed_hosts.split(",") if h.strip()}


def _load_or_create_secret(data_dir: Path) -> str:
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / "secret.key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    key = secrets.token_urlsafe(64)
    key_file.write_text(key, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    if not s.secret_key:
        s.secret_key = _load_or_create_secret(s.data_dir)
    if len(s.secret_key) < 32:
        raise RuntimeError("SECRET_KEY must be at least 32 characters long")
    return s
