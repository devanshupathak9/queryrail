"""Command-line interface."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import queryrail
from queryrail.cli import main

from .conftest import build_policy

GOOD_SQL = "SELECT id FROM orders WHERE tenant_id = 1"
BAD_SQL = "SELECT id FROM orders WHERE tenant_id = 1 OR 1 = 1"


@pytest.fixture
def policy_file(tmp_path: Path) -> Path:
    path = tmp_path / "policy.json"
    path.write_text(build_policy().to_json(), encoding="utf-8")
    return path


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_allowed_query_exits_zero_with_json(policy_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(
        capsys, "check", "--policy", str(policy_file), "--sql", GOOD_SQL, "--scope", "tenant_id=1"
    )
    assert code == 0 and err == ""
    payload = json.loads(out)
    assert payload["allowed"] is True and payload["sql"] == GOOD_SQL


def test_rejected_query_exits_one(policy_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        capsys, "check", "--policy", str(policy_file), "--sql", BAD_SQL, "--scope", "tenant_id=1"
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["allowed"] is False
    assert payload["violations"]


def test_missing_scope_is_a_rejection(policy_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "check", "--policy", str(policy_file), "--sql", GOOD_SQL)
    assert code == 1
    assert "MISSING_RUNTIME_SCOPE" in [v["code"] for v in json.loads(out)["violations"]]


def test_text_format(policy_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        capsys,
        "check",
        "--policy",
        str(policy_file),
        "--sql",
        GOOD_SQL,
        "--scope",
        "tenant_id=1",
        "--format",
        "text",
    )
    assert code == 0
    assert out.strip() == f"[ALLOW] SELECT: {GOOD_SQL}"


def test_string_and_repeated_scope_values(policy_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sql = "SELECT id FROM orders WHERE tenant_id = 'org_1'"
    code, _, _ = run(
        capsys,
        "check",
        "--policy",
        str(policy_file),
        "--sql",
        sql,
        "--scope",
        "tenant_id=org_1",
        "--scope",
        "x=2",
    )
    assert code == 0


def test_sql_from_file_and_stdin(
    policy_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sql_file = tmp_path / "q.sql"
    sql_file.write_text(GOOD_SQL + "\n", encoding="utf-8")
    base = ["check", "--policy", str(policy_file), "--scope", "tenant_id=1"]
    assert run(capsys, *base, "--sql-file", str(sql_file))[0] == 0

    monkeypatch.setattr(sys, "stdin", io.StringIO(GOOD_SQL))
    assert run(capsys, *base, "--sql-file", "-")[0] == 0

    monkeypatch.setattr(sys, "stdin", io.StringIO(BAD_SQL))
    assert run(capsys, *base)[0] == 1  # piped input, no --sql flag


def test_no_sql_on_a_terminal_is_an_error(
    policy_file: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", Tty())
    code, _, err = run(capsys, "check", "--policy", str(policy_file))
    assert code == 2 and "No SQL given" in err


@pytest.mark.parametrize(
    ("scope", "message"),
    [("tenant_id", "key=value"), ("=5", "key=value")],
)
def test_bad_scope_is_a_usage_error(
    policy_file: Path, capsys: pytest.CaptureFixture[str], scope: str, message: str
) -> None:
    code, out, err = run(capsys, "check", "--policy", str(policy_file), "--sql", GOOD_SQL, "--scope", scope)
    assert code == 2 and out == ""
    assert message in err


def test_policy_errors_exit_two_without_traceback(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "missing.json"
    code, _, err = run(capsys, "check", "--policy", str(missing), "--sql", GOOD_SQL)
    assert code == 2 and err.startswith("queryrail: error:") and "Traceback" not in err

    broken = tmp_path / "broken.json"
    broken.write_text("{nope", encoding="utf-8")
    assert run(capsys, "check", "--policy", str(broken), "--sql", GOOD_SQL)[0] == 2

    typo = tmp_path / "typo.json"
    typo.write_text(json.dumps({"tables": {}, "scope_colum": "x"}), encoding="utf-8")
    code, _, err = run(capsys, "check", "--policy", str(typo), "--sql", GOOD_SQL)
    assert code == 2 and "scope_colum" in err


def test_policy_path_without_json_suffix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "policy.txt"
    path.write_text(build_policy().to_json(), encoding="utf-8")
    code, _, _ = run(capsys, "check", "--policy", str(path), "--sql", GOOD_SQL, "--scope", "tenant_id=1")
    assert code == 0


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert queryrail.__version__ in capsys.readouterr().out


def test_sql_and_sql_file_are_mutually_exclusive(policy_file: Path) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--policy", str(policy_file), "--sql", GOOD_SQL, "--sql-file", "x.sql"])
    assert excinfo.value.code == 2


def test_python_dash_m_entry_point(policy_file: Path) -> None:
    src = Path(queryrail.__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(src)}
    proc = subprocess.run(
        [sys.executable, "-m", "queryrail", "check", "--policy", str(policy_file), "--sql", GOOD_SQL,
         "--scope", "tenant_id=1", "--format", "text"],
        capture_output=True, text=True, env=env, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("[ALLOW]")
