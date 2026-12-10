"""Smoke tests: the pipeline works with other SQL dialects, not just Postgres."""

from __future__ import annotations

import pytest

from queryrail import QueryRail

from .conftest import SCOPE, build_policy

DIALECTS = ["postgres", "mysql", "sqlite", "tsql", "bigquery", "snowflake", "duckdb", "oracle"]


@pytest.mark.parametrize("dialect", DIALECTS)
def test_scoped_select_is_allowed(dialect: str) -> None:
    guard = QueryRail(build_policy(dialect=dialect))
    result = guard.validate(
        "SELECT id, status FROM orders WHERE tenant_id = 1 AND status = 'pending'", scope=SCOPE
    )
    assert result.allowed, result.summary()


@pytest.mark.parametrize("dialect", DIALECTS)
def test_scope_bypass_is_blocked(dialect: str) -> None:
    guard = QueryRail(build_policy(dialect=dialect))
    result = guard.validate("SELECT id FROM orders WHERE tenant_id = 1 OR 1 = 1", scope=SCOPE)
    assert not result.allowed


@pytest.mark.parametrize("dialect", DIALECTS)
def test_destructive_statements_are_blocked(dialect: str) -> None:
    guard = QueryRail(build_policy(dialect=dialect))
    for sql in ("DELETE FROM orders WHERE tenant_id = 1", "DROP TABLE orders"):
        assert not guard.validate(sql, scope=SCOPE).allowed


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite", "snowflake", "duckdb"])
def test_limit_cap_is_enforced(dialect: str) -> None:
    guard = QueryRail(build_policy(dialect=dialect, safety={"require_limit": True, "max_limit": 10}))
    assert guard.validate("SELECT id FROM orders WHERE tenant_id = 1 LIMIT 5", scope=SCOPE).allowed
    assert (
        "LIMIT_EXCEEDED"
        in guard.validate("SELECT id FROM orders WHERE tenant_id = 1 LIMIT 50", scope=SCOPE).codes
    )


def test_mysql_hash_comment_is_rejected() -> None:
    guard = QueryRail(build_policy(dialect="mysql"))
    result = guard.validate("SELECT id FROM orders WHERE tenant_id = 1 # hi", scope=SCOPE)
    assert "COMMENTS_FORBIDDEN" in result.codes


def test_mysql_backtick_identifiers_and_sleep() -> None:
    guard = QueryRail(build_policy(dialect="mysql"))
    assert guard.validate("SELECT `id` FROM `orders` WHERE `tenant_id` = 1", scope=SCOPE).allowed
    result = guard.validate("SELECT SLEEP(5) FROM orders WHERE tenant_id = 1", scope=SCOPE)
    assert "BLOCKED_FUNCTION" in result.codes


def test_tsql_waitfor_is_blocked() -> None:
    guard = QueryRail(build_policy(dialect="tsql"))
    assert not guard.validate("WAITFOR DELAY '0:0:5'", scope=SCOPE).allowed
