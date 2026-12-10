"""The shipped example must keep working (and keep telling the truth about its labels)."""

from __future__ import annotations

import runpy
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo.py"


def test_demo_runs_and_labels_match_outcomes(capsys: pytest.CaptureFixture[str]) -> None:
    runpy.run_path(str(DEMO), run_name="__main__")
    out = capsys.readouterr().out
    sections = [block.strip().splitlines() for block in out.split("--- ")[1:]]
    assert len(sections) == 11
    for header, *body in sections:
        label = header.removesuffix(" ---")
        expected = "[ALLOW]" if label.startswith("Allowed") else "[REJECTED]"
        assert body[0].startswith(expected), f"{label}: {body[0]}"


POLICY_JSON = Path(__file__).resolve().parent.parent / "examples" / "policy.json"


def test_example_policy_json_loads_and_enforces() -> None:
    from queryrail import QueryRail

    guard = QueryRail.from_file(POLICY_JSON)
    scope = {"tenant_id": 42}
    ok = guard.validate("SELECT id, status FROM orders WHERE tenant_id = 42 LIMIT 20", scope=scope)
    assert ok.allowed
    bad = guard.validate("SELECT id FROM orders WHERE tenant_id = 42 OR 1=1 LIMIT 20", scope=scope)
    assert not bad.allowed
    assert not guard.validate("DELETE FROM orders", scope=scope).allowed
