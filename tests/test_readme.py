"""Keep the README's runnable snippets honest."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
# Snippets that are deliberately illustrative (they reference a live model / database or an
# already-built ``guard``) are skipped.
ILLUSTRATIVE_MARKERS = ("llm_generate_sql", "result = guard.validate(sql, scope=")


def _blocks() -> list[str]:
    if not README.exists():
        return []
    text = README.read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, re.S)
    return [b for b in blocks if not any(marker in b for marker in ILLUSTRATIVE_MARKERS)]


@pytest.mark.skipif(not README.exists(), reason="README.md not available (e.g. testing an sdist)")
def test_readme_has_runnable_snippets() -> None:
    assert len(_blocks()) >= 4


@pytest.mark.parametrize("block", _blocks(), ids=lambda b: b.strip().splitlines()[0][:40])
def test_readme_snippet_runs(block: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    exec(compile(block, "README.md", "exec"), {"__name__": "__readme__"})
