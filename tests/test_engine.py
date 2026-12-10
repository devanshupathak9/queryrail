"""Engine behaviour: result contract, fail-fast, fail-closed, scope handling."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from types import MappingProxyType

import pytest

import queryrail
from queryrail import QueryRail, SQLGuardrail

from .conftest import SCOPE, GuardFactory

SELECT = "SELECT id, status FROM orders WHERE tenant_id = 1"
STAGE_ORDER = ["parser", "statement", "table", "column", "scope", "safety"]


def test_public_api_and_version() -> None:
    assert queryrail.__version__
    assert SQLGuardrail is QueryRail  # backwards-compatible alias
    for name in queryrail.__all__:
        assert hasattr(queryrail, name), name


class TestResultContract:
    def test_allowed_result_shape(self, guard: QueryRail) -> None:
        result = guard.validate(SELECT, scope=SCOPE)
        assert result.allowed
        assert result.action == "allow"
        assert result.operation == "SELECT"
        assert result.original_sql == SELECT
        assert result.sql == SELECT
        assert result.violations == []
        assert result.codes == []
        assert [s.stage for s in result.stages] == STAGE_ORDER
        assert all(s.passed and s.duration_ms >= 0 for s in result.stages)
        assert result.metadata["dialect"] == "postgres"
        assert result.metadata["tables"] == ["orders"]
        assert result.metadata["rewritten"] is False
        assert result.summary().startswith("[ALLOW] SELECT:")

    def test_result_is_json_serialisable(self, guard: QueryRail) -> None:
        for sql in (SELECT, "DROP TABLE orders", "SELECT * FROM orders WHERE tenant_id = 1"):
            result = guard.validate(sql, scope=SCOPE)
            json.dumps(result.to_dict())

    def test_sql_is_normalised(self, guard: QueryRail) -> None:
        result = guard.validate("select   id\nfrom ORDERS   where tenant_id=1", scope=SCOPE)
        assert result.allowed
        assert result.sql == "SELECT id FROM ORDERS WHERE tenant_id = 1"

    def test_rejected_result_shape(self, guard: QueryRail) -> None:
        result = guard.validate("DELETE FROM orders", scope=SCOPE)
        assert not result.allowed
        assert result.action == "reject"
        assert result.sql is None
        assert result.original_sql == "DELETE FROM orders"
        assert result.codes == ["FORBIDDEN_STATEMENT"]
        assert result.summary().startswith("[REJECTED] statement:FORBIDDEN_STATEMENT")

    def test_stage_reports_mark_failing_stage(self, guard: QueryRail) -> None:
        result = guard.validate("SELECT secret FROM orders WHERE tenant_id = 1", scope=SCOPE)
        passed = {s.stage: s.passed for s in result.stages}
        assert passed["column"] is False
        assert passed["parser"] and passed["statement"] and passed["table"]

    def test_violations_are_collected_across_stages(self, guard: QueryRail) -> None:
        result = guard.validate("SELECT * FROM secrets", scope=SCOPE)
        assert {"UNAUTHORIZED_TABLE", "SELECT_STAR_FORBIDDEN"} <= set(result.codes)
        assert [s.stage for s in result.stages] == STAGE_ORDER


class TestFailFast:
    def test_stops_at_first_failing_stage(self, make_guard: GuardFactory) -> None:
        guard = make_guard(fail_fast=True)
        result = guard.validate("SELECT * FROM secrets", scope=SCOPE)
        assert not result.allowed
        assert [s.stage for s in result.stages] == ["parser", "statement", "table"]
        assert set(result.codes) == {"UNAUTHORIZED_TABLE"}

    def test_stops_after_parse_failure(self, make_guard: GuardFactory) -> None:
        result = make_guard(fail_fast=True).validate("SELECT FROM WHERE", scope=SCOPE)
        assert [s.stage for s in result.stages] == ["parser"]

    def test_comment_violation_stops_pipeline(self, make_guard: GuardFactory) -> None:
        result = make_guard(fail_fast=True).validate(SELECT + " -- hi", scope=SCOPE)
        assert result.codes == ["COMMENTS_FORBIDDEN"]
        assert [s.stage for s in result.stages] == ["parser"]

    def test_default_runs_every_stage_that_can_run(self, guard: QueryRail) -> None:
        result = guard.validate("SELECT * FROM secrets", scope=SCOPE)
        assert [s.stage for s in result.stages] == STAGE_ORDER


class TestFailClosed:
    def test_internal_errors_become_rejections(
        self, guard: QueryRail, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        def boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("kaboom")

        monkeypatch.setattr("queryrail.engine.validate_stage_columns", boom)
        with caplog.at_level(logging.ERROR, logger="queryrail.engine"):
            result = guard.validate(SELECT, scope=SCOPE)
        assert not result.allowed and result.sql is None
        assert result.codes == ["INTERNAL_ERROR"]
        assert "RuntimeError" in result.violations[0].message
        assert "kaboom" not in result.violations[0].message  # do not leak internals to the caller
        assert any("internal error" in rec.message for rec in caplog.records)

    def test_recursion_errors_become_rejections(
        self, guard: QueryRail, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def deep(*_args: object, **_kwargs: object) -> None:
            raise RecursionError

        monkeypatch.setattr("queryrail.engine.validate_stage_safety", deep)
        result = guard.validate(SELECT, scope=SCOPE)
        assert result.codes == ["QUERY_TOO_COMPLEX"]


class TestScopeArgument:
    def test_missing_scope_fails_closed(self, guard: QueryRail) -> None:
        for scope in (None, {}, {"tenant_id": None}, {"other": 1}):
            result = guard.validate(SELECT, scope=scope)
            assert not result.allowed
            assert "MISSING_RUNTIME_SCOPE" in result.codes

    def test_scope_keys_are_case_insensitive(self, guard: QueryRail) -> None:
        assert guard.validate(SELECT, scope={"Tenant_ID": 1}).allowed

    def test_any_mapping_is_accepted_and_not_mutated(self, guard: QueryRail) -> None:
        scope: Mapping[str, int] = MappingProxyType({"tenant_id": 1})
        assert guard.validate(SELECT, scope=scope).allowed
        plain = {"tenant_id": 1}
        guard.validate(SELECT, scope=plain)
        assert plain == {"tenant_id": 1}

    def test_wrong_tenant_is_rejected(self, guard: QueryRail) -> None:
        result = guard.validate(SELECT, scope={"tenant_id": 2})
        assert not result.allowed and "SCOPE_MISMATCH" in result.codes

    def test_string_scope_values(self, guard: QueryRail) -> None:
        sql = "SELECT id FROM orders WHERE tenant_id = 'org_42'"
        assert guard.validate(sql, scope={"tenant_id": "org_42"}).allowed
        assert not guard.validate(sql, scope={"tenant_id": "org_43"}).allowed

    def test_enforce_mode_rewrites_select(self, make_guard: GuardFactory) -> None:
        guard = make_guard(scope_mode="enforce")
        result = guard.validate("SELECT id FROM orders WHERE status = 'pending'", scope=SCOPE)
        assert result.allowed and result.action == "rewrite"
        assert result.sql == "SELECT id FROM orders WHERE status = 'pending' AND tenant_id = 1"

    def test_enforce_mode_parenthesises_or_conditions(self, make_guard: GuardFactory) -> None:
        guard = make_guard(scope_mode="enforce")
        result = guard.validate("SELECT id FROM orders WHERE status = 'a' OR status = 'b'", scope=SCOPE)
        assert result.allowed
        assert result.sql == "SELECT id FROM orders WHERE (status = 'a' OR status = 'b') AND tenant_id = 1"

    def test_enforce_mode_does_not_accept_wrong_tenant(self, make_guard: GuardFactory) -> None:
        guard = make_guard(scope_mode="enforce")
        result = guard.validate("SELECT id FROM orders WHERE tenant_id = 2", scope=SCOPE)
        assert not result.allowed and "SCOPE_MISMATCH" in result.codes

    def test_unscoped_table_needs_no_scope(self, guard: QueryRail) -> None:
        assert guard.validate("SELECT code, name FROM countries", scope=None).allowed

    def test_auto_inject_scope_on_insert(self, make_guard: GuardFactory) -> None:
        guard = make_guard(auto_inject_scope_on_insert=True)
        result = guard.validate("INSERT INTO orders (status) VALUES ('pending')", scope=SCOPE)
        assert result.allowed and result.action == "rewrite"
        assert result.sql == "INSERT INTO orders (status, tenant_id) VALUES ('pending', 1)"

    def test_insert_without_scope_is_rejected_by_default(self, guard: QueryRail) -> None:
        result = guard.validate("INSERT INTO orders (status) VALUES ('pending')", scope=SCOPE)
        assert result.codes == ["MISSING_SCOPE_ON_INSERT"]


class TestSelectPaths:
    """A grab-bag of scope / table / column interactions through the full pipeline."""

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT id FROM orders WHERE tenant_id = 1 OR 1 = 1",
            "SELECT id FROM orders WHERE tenant_id = 1 OR tenant_id = 2",
            "SELECT id FROM orders WHERE tenant_id IN (1, 2)",
            "SELECT id FROM orders WHERE tenant_id <> 2",
            "SELECT id FROM orders WHERE NOT (tenant_id = 2)",
            "SELECT id FROM orders WHERE tenant_id = tenant_id",
            "SELECT id FROM orders WHERE tenant_id = (SELECT 1)",
            "SELECT id FROM orders WHERE (tenant_id = 1 OR status = 'x') AND id > 0 AND 1 = 1",
        ],
    )
    def test_scope_bypass_attempts(self, guard: QueryRail, sql: str) -> None:
        assert not guard.validate(sql, scope=SCOPE).allowed

    def test_parenthesised_scope_filter_is_accepted(self, guard: QueryRail) -> None:
        assert guard.validate(
            "SELECT id FROM orders WHERE (tenant_id = 1) AND (status = 'x')", scope=SCOPE
        ).allowed

    def test_reversed_comparison_is_accepted(self, guard: QueryRail) -> None:
        assert guard.validate("SELECT id FROM orders WHERE 1 = tenant_id", scope=SCOPE).allowed

    def test_join_needs_scope_on_each_table(self, guard: QueryRail) -> None:
        sql = "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE o.tenant_id = 1"
        result = guard.validate(sql, scope=SCOPE)
        assert not result.allowed and "MISSING_SCOPE_FILTER" in result.codes

    def test_unknown_column_and_alias(self, guard: QueryRail) -> None:
        assert (
            "UNAUTHORIZED_COLUMN"
            in guard.validate("SELECT secret FROM orders WHERE tenant_id = 1", scope=SCOPE).codes
        )
        assert (
            "UNKNOWN_TABLE_ALIAS"
            in guard.validate("SELECT x.id FROM orders WHERE tenant_id = 1", scope=SCOPE).codes
        )

    def test_filtering_on_unreadable_column_is_blocked(self, guard: QueryRail) -> None:
        result = guard.validate("SELECT id FROM orders WHERE tenant_id = 1 AND secret = 'x'", scope=SCOPE)
        assert "UNAUTHORIZED_COLUMN" in result.codes

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT id FROM orders WHERE tenant_id = 1 FOR UPDATE",
            "SELECT id INTO newtable FROM orders WHERE tenant_id = 1",
            "SELECT id FROM orders WHERE tenant_id = 1; SELECT id FROM orders WHERE tenant_id = 1",
            "EXPLAIN SELECT id FROM orders WHERE tenant_id = 1",
            "TRUNCATE orders",
            "DROP TABLE orders",
            "CREATE TABLE x (a int)",
            "GRANT ALL ON orders TO public",
            "COPY orders TO '/tmp/x'",
            "",
            "   ",
        ],
    )
    def test_forbidden_statements(self, guard: QueryRail, sql: str) -> None:
        assert not guard.validate(sql, scope=SCOPE).allowed

    def test_ast_budget(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_ast_nodes": 10})
        assert "AST_COMPLEXITY_EXCEEDED" in guard.validate(SELECT, scope=SCOPE).codes

    def test_predicate_budget(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_where_predicates": 2})
        sql = SELECT + " AND status = 'a' AND id > 1 AND id < 9"
        assert "TOO_MANY_PREDICATES" in guard.validate(sql, scope=SCOPE).codes

    def test_join_budget(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_joins": 0})
        sql = "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE o.tenant_id = 1 AND c.tenant_id = 1"
        assert "TOO_MANY_JOINS" in guard.validate(sql, scope=SCOPE).codes

    def test_locking_clauses_can_be_enabled(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_locking_clauses": True})
        assert guard.validate(SELECT + " FOR UPDATE", scope=SCOPE).allowed

    def test_tautology_check_can_be_disabled(self, make_guard: GuardFactory) -> None:
        sql = SELECT + " AND 1 = 1"
        assert not make_guard().validate(sql, scope=SCOPE).allowed
        assert make_guard(safety={"block_tautologies": False}).validate(sql, scope=SCOPE).allowed

    def test_select_star_policies(self, make_guard: GuardFactory) -> None:
        sql = "SELECT * FROM orders WHERE tenant_id = 1"
        assert "SELECT_STAR_FORBIDDEN" in make_guard().validate(sql, scope=SCOPE).codes
        assert make_guard(safety={"allow_select_star": True}).validate(sql, scope=SCOPE).allowed
        assert make_guard().validate("SELECT count(*) FROM orders WHERE tenant_id = 1", scope=SCOPE).allowed


class TestParserEdgeCases:
    def test_bare_semicolon_yields_no_ast(self, guard: QueryRail) -> None:
        result = guard.validate(";", scope=SCOPE)
        assert not result.allowed
        assert result.codes == ["PARSE_ERROR"]

    def test_recursion_error_while_parsing_is_a_parse_error(
        self, guard: QueryRail, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def deep(*_args: object, **_kwargs: object) -> None:
            raise RecursionError

        monkeypatch.setattr("sqlglot.parse", deep)
        result = guard.validate(SELECT, scope=SCOPE)
        assert result.codes == ["PARSE_ERROR"]
        assert "nested too deeply" in result.violations[0].message

    def test_insert_without_runtime_scope(self, guard: QueryRail) -> None:
        result = guard.validate("INSERT INTO orders (tenant_id, status) VALUES (1, 'pending')", scope=None)
        assert result.codes == ["MISSING_RUNTIME_SCOPE"]
