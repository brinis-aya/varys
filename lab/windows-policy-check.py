"""Read-only check of the SentinelProof Windows SCA policy on a real Windows machine.

Evaluates the same rules as `wazuh/policies/sentinelproof_windows.yml` (registry reads and
a few read-only commands such as `net accounts`) WITHOUT installing a Wazuh agent and
without changing anything on the machine. It validates that registry paths, value names
and command outputs match what the rules expect.

It re-implements only the subset of Wazuh SCA syntax used by our policy:
  r:KEY -> VALUE -> EXPECTED        (EXPECTED: literal, or n:REGEX compare OP N)
  c:COMMAND -> r:REGEX | n:REGEX compare OP N
  conditions all / any / none
Results can differ slightly from the real Wazuh engine; use a Windows agent for final proof.

Usage (normal user, no admin needed):  python lab/windows-policy-check.py
"""
from __future__ import annotations

import operator
import re
import subprocess
import sys
from pathlib import Path

import yaml

if sys.platform != "win32":
    sys.exit("Run this on Windows.")
import winreg

POLICY = Path(__file__).resolve().parents[1] / "wazuh" / "policies" / "sentinelproof_windows.yml"
HIVES = {"HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE, "HKLM": winreg.HKEY_LOCAL_MACHINE}
OPS = {"<=": operator.le, ">=": operator.ge, "<": operator.lt, ">": operator.gt, "==": operator.eq, "!=": operator.ne}


def os_regex(pattern: str) -> str:
    """Translate the few OS_Regex escapes we use into Python regex."""
    return pattern.replace(r"\.", ".")


def read_registry(path: str, name: str):
    hive, _, sub = path.partition("\\")
    try:
        with winreg.OpenKey(HIVES[hive], sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return str(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return None


_cmd_cache: dict[str, str] = {}


def run(cmd: str) -> str:
    if cmd not in _cmd_cache:
        try:
            out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30,
                                 encoding="utf-8", errors="replace")
            _cmd_cache[cmd] = out.stdout + out.stderr
        except subprocess.TimeoutExpired:
            _cmd_cache[cmd] = ""
    return _cmd_cache[cmd]


def numeric(pattern: str, lines: list[str]) -> bool | None:
    m = re.match(r"n:(.+?) compare (<=|>=|==|!=|<|>) (\d+)$", pattern.strip())
    if not m:
        raise ValueError(f"unsupported numeric rule {pattern}")
    rx, op, val = os_regex(m.group(1)), m.group(2), int(m.group(3))
    for line in lines:
        hit = re.search(rx, line)
        if hit:
            return OPS[op](int(hit.group(1)), val)
    return None  # pattern not found at all


def eval_rule(rule: str) -> tuple[bool, str]:
    """Return (matched, observed) for one rule string."""
    if rule.startswith("r:"):
        parts = [p.strip() for p in rule[2:].split("->")]
        value = read_registry(parts[0], parts[1]) if len(parts) > 1 else None
        if len(parts) == 2:
            return value is not None, f"{parts[1]}={value}"
        expected = parts[2]
        if value is None:
            return False, f"{parts[1]} not set"
        if expected.startswith("n:"):
            res = numeric(expected, [value])
            return bool(res), f"{parts[1]}={value}"
        return value == expected, f"{parts[1]}={value}"
    if rule.startswith("c:"):
        cmd, _, test = rule[2:].partition(" -> ")
        out = run(cmd)
        lines = out.splitlines()
        if test.startswith("n:"):
            res = numeric(test, lines)
            if res is None and "secedit" in cmd:
                return False, "needs administrator (the Wazuh agent runs as SYSTEM)"
            return bool(res), "no match in output" if res is None else "compared"
        rx = os_regex(test[2:])
        return any(re.search(rx, ln) for ln in lines), f"{len(lines)} output lines"
    raise ValueError(f"unsupported rule {rule}")


def main() -> int:
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    req_ok = any(eval_rule(r)[0] for r in policy["requirements"]["rules"])
    print(f"Policy: {policy['policy']['name']}\nRequirement (is Windows): {'ok' if req_ok else 'NOT MET'}\n")
    results = []
    for chk in policy["checks"]:
        sp = next(v[0] for c in chk["compliance"] for k, v in c.items() if k == "sentinelproof")
        evals = [eval_rule(r) for r in chk["rules"]]
        hits = [m for m, _ in evals]
        cond = chk["condition"]
        passed = all(hits) if cond == "all" else any(hits) if cond == "any" else not any(hits)
        detail = "; ".join(o for _, o in evals)
        results.append((sp, passed, chk["title"], detail))
        print(f"{sp}  {'PASS' if passed else 'FAIL'}  {chk['title'][:60]:60s}  [{detail[:70]}]")
    print(f"\n{sum(r[1] for r in results)} pass / {sum(not r[1] for r in results)} fail on this machine")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
