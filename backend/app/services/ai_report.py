"""AI report (F17): turn check results into a plain-language summary with Claude.

Privacy: only check ids/titles, results, severities, drift and device *names* are sent.
No IP addresses, MAC addresses, raw outputs, observed values, credentials or settings
leave the server. The exact payload sent is stored with the report for audit.
If the API is not configured or fails, a deterministic summary is produced instead.
"""
from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Check, Device, Evidence
from app.services.queries import latest_evidence

log = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are a security compliance assistant writing for the IT administrator and the "
    "manager of a small organisation. You receive JSON with the latest result of each "
    "security check per device (network exposure checks and CIS-based server configuration "
    "checks), plus the changes (drift) that happened during the period. Write a short report "
    "in Markdown with exactly these sections: '## Overview' (3-5 sentences, overall posture and "
    "the pass rate), '## Most urgent issues' (bullet list, highest severity first, at most 8, "
    "each naming the device and why it matters in one sentence), '## Changes during the period' "
    "(regressions and fixes), and '## Recommended next steps' (at most 5 concrete actions). Use "
    "plain language a non-expert manager understands. Only use facts present in the JSON; do not "
    "invent devices, numbers or vulnerabilities."
)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def build_input(db: Session, period_from: str, period_to: str) -> dict:
    latest = latest_evidence(db, until=period_to)
    checks = {c.id: c for c in db.scalars(select(Check))}
    devices = {d.id: d for d in db.scalars(select(Device))}

    def dev_name(device_id: int) -> str:
        d = devices.get(device_id)
        # names only, never IP addresses
        return (d.hostname or d.wazuh_agent_name or f"device-{device_id}") if d else f"device-{device_id}"

    per_device: dict[str, list[dict]] = defaultdict(list)
    counts: Counter = Counter()
    for e in latest:
        c = checks.get(e.check_ref_id)
        counts[e.result] += 1
        per_device[dev_name(e.device_id)].append({
            "check": e.check_id, "title": e.title, "result": e.result,
            "severity": c.severity if c else "medium",
        })
    changes = db.scalars(
        select(Evidence).where(
            Evidence.collected_at >= period_from, Evidence.collected_at <= period_to,
            Evidence.drift.in_(("pass_to_fail", "fail_to_pass")),
        ).order_by(Evidence.id)
    ).all()
    failing = sorted(
        ({"device": dev, **r} for dev, rows in per_device.items() for r in rows if r["result"] == "fail"),
        key=lambda r: SEVERITY_RANK.get(r["severity"], 9),
    )
    return {
        "period": {"from": period_from, "to": period_to},
        "totals": {"devices": len(per_device), "checks": sum(counts.values()), **dict(counts)},
        "failing_checks": failing[:150],
        "changes": [
            {"device": dev_name(e.device_id), "check": e.check_id, "title": e.title, "change": e.drift,
             "at": e.collected_at}
            for e in changes[-100:]
        ],
        "devices": [
            {"device": dev, "passed": sum(r["result"] == "pass" for r in rows),
             "failed": sum(r["result"] == "fail" for r in rows)}
            for dev, rows in sorted(per_device.items())
        ],
    }


def fallback_summary(data: dict) -> str:
    t = data["totals"]
    total = t.get("checks", 0)
    passed = t.get("pass", 0)
    rate = f"{(100 * passed / total):.0f}%" if total else "n/a"
    lines = [
        "## Overview",
        f"{t.get('devices', 0)} devices were checked against {total} check results "
        f"({passed} passed, {t.get('fail', 0)} failed; pass rate {rate}) for the period "
        f"{data['period']['from']} to {data['period']['to']}.",
        "",
        "## Most urgent issues",
    ]
    if data["failing_checks"]:
        for f in data["failing_checks"][:8]:
            lines.append(f"- **{f['device']}** - {f['title']} ({f['check']}, severity {f['severity']})")
    else:
        lines.append("- No failing checks.")
    lines += ["", "## Changes during the period"]
    reg = [c for c in data["changes"] if c["change"] == "pass_to_fail"]
    fix = [c for c in data["changes"] if c["change"] == "fail_to_pass"]
    lines.append(f"- {len(reg)} regression(s) (pass to fail), {len(fix)} fix(es) (fail to pass).")
    for c in reg[-5:]:
        lines.append(f"  - Regression on **{c['device']}**: {c['title']} at {c['at']}")
    lines += ["", "## Recommended next steps",
              "- Fix the critical and high severity failures listed above first.",
              "- Re-run the checks after each fix so new evidence records the correction.",
              "- Export the evidence for the auditor from the Evidence page."]
    lines += ["", "_Generated without AI (deterministic summary)._"]
    return "\n".join(lines)


def generate(data: dict) -> tuple[str, str, bool]:
    """Return (markdown, model, used_fallback)."""
    s = get_settings()
    if not s.anthropic_api_key:
        return fallback_summary(data), "fallback", True
    try:
        import anthropic

        client = anthropic.Anthropic(api_key=s.anthropic_api_key, timeout=s.ai_timeout_seconds, max_retries=2)
        response = client.beta.messages.create(
            model=s.ai_model,
            max_tokens=16000,
            system=SYSTEM_PROMPT,
            output_config={"effort": "low"},
            # On a policy decline, the API re-runs the request on a fallback model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user", "content": "Security check results:\n" + json.dumps(data, indent=1)}],
        )
        if response.stop_reason == "refusal":
            log.warning("AI report request declined; using the deterministic summary")
            return fallback_summary(data), "fallback", True
        text = "".join(b.text for b in response.content if b.type == "text").strip()
        if not text:
            return fallback_summary(data), "fallback", True
        return text, response.model, False
    except Exception as exc:  # noqa: BLE001 - any API problem falls back, never breaks the page
        log.warning("AI report failed (%s); using the deterministic summary", exc.__class__.__name__)
        return fallback_summary(data), "fallback", True
