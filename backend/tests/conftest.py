"""Test configuration: an isolated SQLite database in a temp folder, rebuilt for every test."""
from __future__ import annotations

import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="sentinelproof-tests-")
os.environ["DATA_DIR"] = _TMP
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{_TMP}/test.db"
os.environ["SECRET_KEY"] = "test-secret-key-" + "x" * 48
os.environ["ENABLE_SCHEDULER"] = "false"
os.environ["ANTHROPIC_API_KEY"] = ""
os.environ["SSH_ALLOWED_HOSTS"] = ""

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.security import login_throttle  # noqa: E402

ADMIN = {"username": "admin", "password": "Adm1nPassw0rd"}


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    login_throttle.clear()
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:  # runs the lifespan: migrations + catalogue seed
        yield c


@pytest.fixture
def admin_headers(client) -> dict:
    r = client.post("/api/setup/admin", json=ADMIN)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def viewer_headers(client, admin_headers) -> dict:
    r = client.post("/api/users", json={"username": "auditor", "password": "Aud1torPassw0rd", "role": "viewer"},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/auth/login", json={"username": "auditor", "password": "Aud1torPassw0rd"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
