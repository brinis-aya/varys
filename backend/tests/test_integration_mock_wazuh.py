"""Integration test: the real Wazuh client and collector against the mock Wazuh API
(lab/mock-wazuh), including authentication, pagination and drift."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.services import scan_runner
from app.services.wazuh_client import WazuhClient, WazuhConfig, WazuhError
from tests.test_api import _wait

MOCK_PATH = Path(__file__).resolve().parents[2] / "lab" / "mock-wazuh" / "app.py"


@pytest.fixture
def mock_wazuh():
    spec = importlib.util.spec_from_file_location("mock_wazuh_app", MOCK_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["mock_wazuh_app"] = mod
    spec.loader.exec_module(mod)
    mod.mock_reset()
    return mod


def _client_factory(mod):
    def make(cfg, http_client=None):
        return WazuhClient(cfg, http_client=TestClient(mod.app, base_url="http://mock-wazuh:55000"))
    return make


def test_client_against_mock(mock_wazuh):
    cfg = WazuhConfig(url="http://mock-wazuh:55000", user="wazuh", password="wazuh")
    with WazuhClient(cfg, http_client=TestClient(mock_wazuh.app)) as wc:
        agents = wc.agents()
        assert {a["name"] for a in agents} >= {"linux-good", "linux-bad", "windows-agent"}
        pols = wc.sca_policies("002")
        assert pols[0]["policy_id"] == "sentinelproof_linux"
        checks = wc.sca_checks("002", "sentinelproof_linux")
        assert len(checks) == 13


def test_bad_credentials(mock_wazuh):
    cfg = WazuhConfig(url="http://x", user="wazuh", password="nope")
    with pytest.raises(WazuhError, match="rejected"):
        WazuhClient(cfg, http_client=TestClient(mock_wazuh.app)).authenticate()


def test_full_collection_with_drift(client, admin_headers, monkeypatch, mock_wazuh):
    monkeypatch.setattr(scan_runner, "WazuhClient", _client_factory(mock_wazuh))
    client.put("/api/settings", headers=admin_headers,
               json={"wazuh.url": "http://mock-wazuh:55000", "wazuh.user": "wazuh", "wazuh.password": "wazuh"})
    run = _wait(client, admin_headers, client.post("/api/scans/wazuh", headers=admin_headers).json()["id"])
    assert run["status"] == "finished", run
    assert run["summary"]["agents"] == 3
    assert run["summary"]["evidence"] == 13 * 2 + 11
    devices = {d["wazuh_agent_name"]: d for d in client.get("/api/devices", headers=admin_headers).json()}
    assert devices["linux-good"]["failed"] == 0
    assert devices["linux-bad"]["failed"] == 8
    assert devices["windows-agent"]["type"] == "workstation"

    # Scenario 3: someone re-enables SSH password login on linux-good
    mock_wazuh.mock_set(mock_wazuh.SetResult(agent="001", check="SP-L-002", result="failed"))
    run = _wait(client, admin_headers, client.post("/api/scans/wazuh", headers=admin_headers).json()["id"])
    assert run["summary"]["regressions"] == 1
    ev = client.get("/api/evidence", params={"drift": "pass_to_fail"}, headers=admin_headers).json()["items"]
    assert ev[0]["check_id"] == "SP-L-002" and ev[0]["device_name"] == "linux-good"
    assert ev[0]["previous_result"] == "pass"
