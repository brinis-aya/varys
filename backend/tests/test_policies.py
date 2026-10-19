"""The Wazuh SCA policies, the mock and the catalogue must describe the same checks."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.data.catalogue import WAZUH_CHECKS

yaml = pytest.importorskip("yaml")
POLICIES = Path(__file__).resolve().parents[2] / "wazuh" / "policies"


def _policy_ids(name: str) -> list[str]:
    doc = yaml.safe_load((POLICIES / name).read_text(encoding="utf-8"))
    ids = []
    for check in doc["checks"]:
        assert check["rules"], check["id"]
        assert check["condition"] in ("all", "any", "none")
        comp = {k: v for c in check["compliance"] for k, v in c.items()}
        ids.append(comp["sentinelproof"][0])
    return ids


@pytest.mark.parametrize("name,platform", [("sentinelproof_linux.yml", "linux"),
                                           ("sentinelproof_windows.yml", "windows")])
def test_policy_matches_catalogue(name, platform):
    expected = [c["check_id"] for c in WAZUH_CHECKS if c["platform"] == platform]
    assert _policy_ids(name) == expected


def test_check_ids_unique_across_policies():
    all_ids = []
    for name in ("sentinelproof_linux.yml", "sentinelproof_windows.yml"):
        doc = yaml.safe_load((POLICIES / name).read_text(encoding="utf-8"))
        all_ids += [c["id"] for c in doc["checks"]]
    assert len(all_ids) == len(set(all_ids))
