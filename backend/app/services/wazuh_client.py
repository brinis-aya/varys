"""Wazuh API client (F4): authenticate, list agents, pull SCA results per agent."""
from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

log = logging.getLogger(__name__)


class WazuhError(RuntimeError):
    pass


@dataclass
class WazuhConfig:
    url: str
    user: str
    password: str
    verify_ssl: bool = False
    timeout: float = 30.0


class WazuhClient:
    """Minimal client for the Wazuh server API (v4.x, port 55000)."""

    def __init__(self, cfg: WazuhConfig, http_client: httpx.Client | None = None):
        if not cfg.url or not cfg.user or not cfg.password:
            raise WazuhError("Wazuh API is not configured (URL, user and password are required)")
        self.cfg = cfg
        # `http_client` lets tests plug in the mock Wazuh app directly.
        self._http = http_client or httpx.Client(base_url=cfg.url.rstrip("/"), verify=cfg.verify_ssl,
                                                 timeout=cfg.timeout)
        self._token: str | None = None

    def __enter__(self) -> "WazuhClient":
        return self

    def __exit__(self, *exc) -> None:
        self._http.close()

    # -- auth --------------------------------------------------------------
    def authenticate(self) -> str:
        try:
            r = self._http.post("/security/user/authenticate", auth=(self.cfg.user, self.cfg.password))
        except httpx.HTTPError as exc:
            raise WazuhError(f"cannot reach the Wazuh API at {self.cfg.url}: {exc}") from None
        if r.status_code == 401:
            raise WazuhError("Wazuh API rejected the credentials")
        if r.status_code >= 400:
            raise WazuhError(f"Wazuh authentication failed with HTTP {r.status_code}")
        try:
            self._token = r.json()["data"]["token"]
        except (ValueError, KeyError, TypeError):
            raise WazuhError("unexpected authentication response from Wazuh") from None
        return self._token

    def _get(self, path: str, params: dict | None = None) -> dict:
        if self._token is None:
            self.authenticate()
        for attempt in (1, 2):
            try:
                r = self._http.get(path, params=params, headers={"Authorization": f"Bearer {self._token}"})
            except httpx.HTTPError as exc:
                raise WazuhError(f"Wazuh API request failed: {exc}") from None
            if r.status_code == 401 and attempt == 1:  # token expired (default lifetime 900 s)
                self.authenticate()
                continue
            if r.status_code >= 400:
                raise WazuhError(f"Wazuh API {path} returned HTTP {r.status_code}")
            try:
                return r.json()
            except ValueError:
                raise WazuhError(f"Wazuh API {path} returned invalid JSON") from None
        raise WazuhError("Wazuh authentication expired")

    def _paged(self, path: str, params: dict | None = None, page_size: int = 500) -> list[dict]:
        items: list[dict] = []
        offset = 0
        while True:
            p = dict(params or {}, limit=page_size, offset=offset)
            data = self._get(path, p).get("data", {})
            batch = data.get("affected_items", [])
            items.extend(batch)
            total = data.get("total_affected_items", len(items))
            offset += len(batch)
            if not batch or offset >= total:
                return items

    # -- resources ---------------------------------------------------------
    def info(self) -> dict:
        return self._get("/").get("data", {})

    def agents(self) -> list[dict]:
        return self._paged("/agents", {"select": "id,name,ip,status,os.name,os.platform,os.version"})

    def sca_policies(self, agent_id: str) -> list[dict]:
        return self._paged(f"/sca/{agent_id}")

    def sca_checks(self, agent_id: str, policy_id: str) -> list[dict]:
        return self._paged(f"/sca/{agent_id}/checks/{policy_id}")


def normalise_result(check: dict) -> str:
    """Map Wazuh SCA results (passed / failed / not applicable) to ours."""
    raw = (check.get("result") or check.get("status") or "").strip().lower()
    if raw == "passed":
        return "pass"
    if raw == "failed":
        return "fail"
    if raw in ("not applicable", "not_applicable", "invalid"):
        return "not_applicable"
    return "error"


def cis_reference(check: dict) -> str | None:
    """Extract the CIS control id from a check's compliance mapping, if any."""
    comp = check.get("compliance")
    if isinstance(comp, list):
        for c in comp:
            if isinstance(c, dict) and c.get("key") == "cis":
                return str(c.get("value"))
    elif isinstance(comp, dict) and comp.get("cis"):
        v = comp["cis"]
        return ",".join(v) if isinstance(v, list) else str(v)
    return None


def sentinelproof_id(check: dict) -> str | None:
    """Our custom policies carry the SentinelProof id in compliance (key 'sentinelproof')."""
    comp = check.get("compliance")
    if isinstance(comp, list):
        for c in comp:
            if isinstance(c, dict) and c.get("key") == "sentinelproof":
                return str(c.get("value"))
    elif isinstance(comp, dict) and comp.get("sentinelproof"):
        v = comp["sentinelproof"]
        return v[0] if isinstance(v, list) else str(v)
    return None


def describe_observation(check: dict) -> str:
    """Wazuh does not return the live value, only the result and the rules it evaluated."""
    result = check.get("result") or check.get("status") or "unknown"
    parts = [f"Wazuh SCA result: {result}"]
    if check.get("reason"):
        parts.append(f"reason: {check['reason']}")
    rules = check.get("rules") or []
    if rules:
        parts.append("evaluated: " + "; ".join(str(r.get("rule", r)) if isinstance(r, dict) else str(r) for r in rules[:6]))
    target = check.get("file") or check.get("command") or check.get("registry") or check.get("directory")
    if target:
        parts.append(f"target: {target}")
    return " | ".join(parts)
