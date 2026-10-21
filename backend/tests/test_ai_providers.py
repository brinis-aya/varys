"""AI report provider chain: Claude -> local model (Ollama) -> deterministic summary."""
from __future__ import annotations

import httpx

from app.config import get_settings
from app.services import ai_report

DATA = {"period": {"from": "a", "to": "b"}, "totals": {"devices": 1, "checks": 2, "pass": 1, "fail": 1},
        "failing_checks": [{"device": "linux-bad", "check": "NET-TELNET", "title": "Telnet", "result": "fail",
                            "severity": "critical"}], "changes": [], "devices": []}


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("boom", request=None, response=None)

    def json(self):
        return self.payload


def test_local_model_used_when_configured(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "anthropic_api_key", "")
    monkeypatch.setattr(s, "ollama_url", "http://ollama:11434")
    sent = {}

    def fake_post(url, json=None, timeout=None):
        sent.update(url=url, body=json)
        return FakeResponse({"message": {"content": "## Overview\nLocal summary"}})

    monkeypatch.setattr(ai_report.httpx, "post", fake_post)
    text, model, fallback = ai_report.generate(DATA)
    assert not fallback and text.startswith("## Overview") and model.endswith("(local)")
    assert sent["url"] == "http://ollama:11434/api/chat"
    assert "192.168." not in str(sent["body"])  # privacy filter still applies (names only)


def test_local_model_failure_falls_back(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "anthropic_api_key", "")
    monkeypatch.setattr(s, "ollama_url", "http://ollama:11434")

    def down(*_a, **_k):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(ai_report.httpx, "post", down)
    text, model, fallback = ai_report.generate(DATA)
    assert fallback and model == "fallback" and "## Overview" in text


def test_status_describes_chain(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "anthropic_api_key", "")
    monkeypatch.setattr(s, "ollama_url", "http://ollama:11434")
    assert ai_report.status() == {"configured": True, "model": f"local {s.ollama_model} → built-in summary"}
