"""Regression tests for bypasses and bugs found during the 0.1 security review.

Each test documents a query that used to be accepted (or crashed the validator).
"""

from __future__ import annotations

import pytest
import sqlglot
from sqlglot import exp

from queryrail import ColumnRule, QueryRail

from .conftest import SCOPE, GuardFactory


def assert_rejected(guard: QueryRail, sql: str, *codes: str, dialect_scope=SCOPE) -> None:
    result = guard.validate(sql, scope=dialect_scope)
    assert not result.allowed, f"unexpectedly allowed: {result.sql}"
    assert result.action == "reject"
    assert result.sql is None
    for code in codes:
        assert code in result.codes, f"{code} not in {result.codes}"


def assert_allowed(guard: QueryRail, sql: str, *, dialect_scope=SCOPE) -> str:
    result = guard.validate(sql, scope=dialect_scope)
    assert result.allowed, result.summary()
    assert result.sql
    return result.sql


class TestDataModifyingCtes:
    """``WITH d AS (DELETE ...)`` used to smuggle DML past the statement-type check."""

    @pytest.mark.parametrize(
        "sql",
        [
            "WITH d AS (DELETE FROM orders WHERE tenant_id = 1 RETURNING id) SELECT id FROM d",
            "WITH u AS (UPDATE orders SET status = 'pending' WHERE id = 1 AND tenant_id = 1 RETURNING id) "
            "SELECT id FROM u",
            "WITH i AS (INSERT INTO orders (tenant_id, status) VALUES (1, 'pending') RETURNING id) "
            "SELECT id FROM i",
            "WITH d AS (DELETE FROM orders WHERE tenant_id = 1 RETURNING id) "
            "UPDATE orders SET status = 'pending' WHERE id = 1 AND tenant_id = 1",
        ],
    )
    def test_rejected_even_when_ctes_are_allowed(self, make_guard: GuardFactory, sql: str) -> None:
        guard = make_guard(safety={"allow_ctes": True})
        assert_rejected(guard, sql, "NESTED_STATEMENT_FORBIDDEN")

    def test_plain_cte_still_works(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_ctes": True})
        assert_allowed(
            guard,
            "WITH recent AS (SELECT id, status FROM orders WHERE tenant_id = 1) SELECT id FROM recent",
        )


class TestParserNeverRaises:
    @pytest.mark.parametrize(
        "sql",
        ["SELECT id FROM orders WHERE tenant_id = 1 AND status = 'abc", "SELECT 'x", 'SELECT "unterminated'],
    )
    def test_tokenizer_errors_become_violations(self, guard: QueryRail, sql: str) -> None:
        assert_rejected(guard, sql, "PARSE_ERROR")

    @pytest.mark.parametrize("bad", [None, b"SELECT 1", 42, ["SELECT 1"]])
    def test_non_string_input_is_rejected(self, guard: QueryRail, bad: object) -> None:
        result = guard.validate(bad)  # type: ignore[arg-type]
        assert not result.allowed
        assert result.codes == ["INVALID_SQL_TYPE"]
        assert isinstance(result.original_sql, str)

    def test_extremely_deep_nesting_is_rejected(self, guard: QueryRail) -> None:
        sql = "SELECT id FROM orders WHERE tenant_id = 1 AND " + "(" * 3000 + "id = 1" + ")" * 3000
        result = guard.validate(sql, scope=SCOPE)
        assert not result.allowed

    def test_oversized_sql_is_rejected_before_parsing(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_sql_length": 100})
        sql = (
            "SELECT id FROM orders WHERE tenant_id = 1 AND status IN (" + ", ".join(["'pending'"] * 30) + ")"
        )
        assert_rejected(guard, sql, "SQL_TOO_LONG")

    def test_sql_length_limit_can_be_disabled(self, make_guard: GuardFactory) -> None:
        guard = make_guard(
            safety={"max_sql_length": None, "max_ast_nodes": 10_000, "max_where_predicates": 500}
        )
        values = ", ".join(f"'v{i}'" for i in range(2000))
        result = guard.validate(
            f"SELECT id FROM orders WHERE tenant_id = 1 AND status IN ({values})", scope=SCOPE
        )
        assert "SQL_TOO_LONG" not in result.codes


class TestSchemaQualifiedTables:
    """Policies are keyed by bare table name; a qualifier must not redirect to another relation."""

    def test_unknown_schema_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(guard, "SELECT id FROM evil_schema.orders WHERE tenant_id = 1", "UNAUTHORIZED_SCHEMA")

    def test_catalog_qualified_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(
            guard, "SELECT id FROM otherdb.public.orders WHERE tenant_id = 1", "UNAUTHORIZED_SCHEMA"
        )

    def test_qualified_write_targets_are_rejected(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "UPDATE evil.orders SET status = 'pending' WHERE id = 1 AND tenant_id = 1",
            "UNAUTHORIZED_SCHEMA",
        )
        assert_rejected(
            guard,
            "INSERT INTO evil.orders (tenant_id, status) VALUES (1, 'pending')",
            "UNAUTHORIZED_SCHEMA",
        )

    def test_allowed_schema_may_be_used(self, make_guard: GuardFactory) -> None:
        guard = make_guard(allowed_schemas=frozenset({"public"}))
        assert_allowed(guard, "SELECT id FROM public.orders WHERE tenant_id = 1")
        assert_rejected(guard, "SELECT id FROM private.orders WHERE tenant_id = 1", "UNAUTHORIZED_SCHEMA")

    def test_catalog_is_rejected_even_if_schema_is_allowed(self, make_guard: GuardFactory) -> None:
        guard = make_guard(allowed_schemas=frozenset({"public"}))
        assert_rejected(
            guard, "SELECT id FROM other.public.orders WHERE tenant_id = 1", "UNAUTHORIZED_SCHEMA"
        )


class TestRowLimits:
    def test_fetch_first_cannot_bypass_max_limit(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"require_limit": True, "max_limit": 10})
        assert_rejected(
            guard,
            "SELECT id FROM orders WHERE tenant_id = 1 FETCH FIRST 99999999 ROWS ONLY",
            "LIMIT_EXCEEDED",
        )

    def test_fetch_first_within_bounds_is_allowed(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"require_limit": True, "max_limit": 10})
        assert_allowed(guard, "SELECT id FROM orders WHERE tenant_id = 1 FETCH FIRST 5 ROWS ONLY")

    def test_fetch_percent_is_rejected(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"require_limit": True, "max_limit": 10})
        assert_rejected(
            guard,
            "SELECT id FROM orders WHERE tenant_id = 1 FETCH FIRST 50 PERCENT ROWS ONLY",
            "INVALID_LIMIT",
        )

    def test_fetch_is_capped_by_auto_limit(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_limit": 10, "auto_limit": True})
        result = guard.validate(
            "SELECT id FROM orders WHERE tenant_id = 1 FETCH FIRST 999 ROWS ONLY", scope=SCOPE
        )
        assert result.allowed and result.action == "rewrite"
        assert result.sql is not None and "LIMIT 10" in result.sql

    def test_auto_limit_injects_limit_without_require_limit(self, make_guard: GuardFactory) -> None:
        """``auto_limit`` alone used to be a no-op, leaving queries unbounded."""
        guard = make_guard(safety={"max_limit": 50, "auto_limit": True, "require_limit": False})
        result = guard.validate("SELECT id FROM orders WHERE tenant_id = 1", scope=SCOPE)
        assert result.allowed and result.action == "rewrite"
        assert result.sql is not None and result.sql.endswith("LIMIT 50")
        assert result.metadata["rewritten"] is True

    def test_auto_limit_lowers_oversized_limit(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"max_limit": 50, "auto_limit": True})
        result = guard.validate("SELECT id FROM orders WHERE tenant_id = 1 LIMIT 5000", scope=SCOPE)
        assert result.allowed and result.sql is not None and result.sql.endswith("LIMIT 50")

    def test_missing_limit_without_auto_limit_is_allowed_unless_required(
        self, make_guard: GuardFactory
    ) -> None:
        sql = "SELECT id FROM orders WHERE tenant_id = 1"
        assert_allowed(make_guard(safety={"require_limit": False}), sql)
        assert_rejected(make_guard(safety={"require_limit": True}), sql, "MISSING_LIMIT")

    @pytest.mark.parametrize("clause", ["LIMIT 0", "LIMIT ALL", "LIMIT -1", "LIMIT 1.5"])
    def test_invalid_limit_values(self, make_guard: GuardFactory, clause: str) -> None:
        guard = make_guard(safety={"require_limit": True})
        result = guard.validate(f"SELECT id FROM orders WHERE tenant_id = 1 {clause}", scope=SCOPE)
        assert not result.allowed

    def test_limit_applies_to_set_operations(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_unions": True, "require_limit": True, "max_limit": 100})
        union = "SELECT id FROM orders WHERE tenant_id = 1 UNION SELECT id FROM customers WHERE tenant_id = 1"
        assert_rejected(guard, union, "MISSING_LIMIT")
        assert_rejected(guard, union + " LIMIT 1000", "LIMIT_EXCEEDED")
        assert_allowed(guard, union + " LIMIT 10")


class TestUnionsAndInsertSelectAreNotSubqueries:
    def test_top_level_union_is_not_a_subquery(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_unions": True, "allow_subqueries": False})
        assert_allowed(
            guard,
            "SELECT id FROM orders WHERE tenant_id = 1 UNION SELECT id FROM customers WHERE tenant_id = 1",
        )

    def test_union_still_rejected_when_disallowed(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "SELECT id FROM orders WHERE tenant_id = 1 UNION SELECT id FROM customers WHERE tenant_id = 1",
            "UNION_FORBIDDEN",
        )

    def test_nested_subquery_is_still_a_subquery(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_unions": True})
        assert_rejected(
            guard,
            "SELECT id FROM orders WHERE tenant_id = 1 AND customer_id IN "
            "(SELECT id FROM customers WHERE tenant_id = 1)",
            "SUBQUERIES_FORBIDDEN",
        )

    def test_insert_select_source_is_not_a_subquery(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_insert_select": True, "allow_subqueries": False})
        assert_allowed(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 1, 'pending' FROM customers WHERE tenant_id = 1",
        )


class TestInsertSelectScope:
    """``INSERT ... SELECT`` used to let a model write rows into another tenant."""

    @pytest.fixture
    def guard(self, make_guard: GuardFactory) -> QueryRail:
        return make_guard(safety={"allow_insert_select": True})

    def test_forged_tenant_literal_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 999, 'pending' FROM customers WHERE tenant_id = 1",
            "SCOPE_MISMATCH_ON_INSERT",
        )

    def test_tenant_copied_from_column_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT id, 'pending' FROM customers WHERE tenant_id = 1",
            "SCOPE_MISMATCH_ON_INSERT",
        )

    def test_correct_tenant_literal_is_allowed(self, guard: QueryRail) -> None:
        assert_allowed(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 1, 'pending' FROM customers WHERE tenant_id = 1",
        )

    def test_missing_scope_column_is_rejected_in_strict_mode(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "INSERT INTO orders (status) SELECT 'pending' FROM customers WHERE tenant_id = 1",
            "MISSING_SCOPE_ON_INSERT",
        )

    def test_missing_scope_column_is_injected_in_enforce_mode(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_insert_select": True}, scope_mode="enforce")
        result = guard.validate(
            "INSERT INTO orders (status) SELECT 'pending' FROM customers WHERE tenant_id = 1", scope=SCOPE
        )
        assert result.allowed and result.action == "rewrite"
        assert result.sql == (
            "INSERT INTO orders (status, tenant_id) SELECT 'pending', 1 FROM customers WHERE tenant_id = 1"
        )

    def test_column_rules_apply_to_selected_values(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 1, 'bogus' FROM customers WHERE tenant_id = 1",
            "VALUE_NOT_IN_ALLOWLIST",
        )

    def test_projection_count_must_match_columns(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 1 FROM customers WHERE tenant_id = 1",
            "INSERT_VALUE_COUNT_MISMATCH",
        )

    def test_set_operation_source_is_unverifiable(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_insert_select": True, "allow_unions": True})
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) SELECT 1, 'pending' FROM customers WHERE tenant_id = 1 "
            "UNION SELECT 1, 'pending' FROM customers WHERE tenant_id = 1",
            "INSERT_SCOPE_UNVERIFIABLE",
        )


class TestNonLiteralValues:
    """Value rules can only be checked on literals, so non-literals must not slip past them."""

    @pytest.mark.parametrize(
        "sql",
        [
            "UPDATE orders SET status = notes WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET status = 'can' || 'celled' WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET status = CASE WHEN id = 1 THEN 'hacked' ELSE 'pending' END "
            "WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET total = total * 1000 WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET status = UPPER('pending') WHERE id = 1 AND tenant_id = 1",
            "INSERT INTO orders (tenant_id, status) VALUES (1, LOWER('HACKED'))",
        ],
    )
    def test_non_literal_into_constrained_column_is_rejected(self, guard: QueryRail, sql: str) -> None:
        assert_rejected(guard, sql, "NON_LITERAL_VALUE")

    def test_opt_out_per_rule(self, make_guard: GuardFactory) -> None:
        guard = make_guard(
            orders_rules={"total": ColumnRule(max_value=1000, allow_non_literal=True)},
        )
        assert_allowed(guard, "UPDATE orders SET total = total + 1 WHERE id = 1 AND tenant_id = 1")

    def test_unconstrained_column_accepts_expressions(self, make_guard: GuardFactory) -> None:
        guard = make_guard(orders_rules={})
        assert_allowed(guard, "UPDATE orders SET notes = status WHERE id = 1 AND tenant_id = 1")

    @pytest.mark.parametrize(
        "sql",
        [
            "UPDATE orders SET status = 'pending'::text WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET status = CAST('pending' AS TEXT) WHERE id = 1 AND tenant_id = 1",
            "UPDATE orders SET total = 5::int WHERE id = 1 AND tenant_id = 1",
        ],
    )
    def test_value_preserving_casts_count_as_literals(self, guard: QueryRail, sql: str) -> None:
        assert_allowed(guard, sql)

    def test_cast_does_not_launder_wrong_values(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "UPDATE orders SET status = 'bogus'::text WHERE id = 1 AND tenant_id = 1",
            "VALUE_NOT_IN_ALLOWLIST",
        )

    def test_scope_filter_accepts_cast_literal(self, guard: QueryRail) -> None:
        assert_allowed(guard, "SELECT id FROM orders WHERE tenant_id = 1::int")

    def test_type_changing_cast_is_not_a_literal(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "UPDATE orders SET total = '5'::int WHERE id = 1 AND tenant_id = 1",
            "NON_LITERAL_VALUE",
        )


class TestUpsertScope:
    """The inserted row is in scope, but the row it *conflicts with* may not be."""

    UPSERT = (
        "INSERT INTO orders (tenant_id, status) VALUES (1, 'pending') "
        "ON CONFLICT (id) DO UPDATE SET status = 'cancelled'"
    )

    @pytest.fixture
    def guard(self, make_guard: GuardFactory) -> QueryRail:
        return make_guard(safety={"allow_upsert": True})

    def test_upsert_without_scope_predicate_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(guard, self.UPSERT, "UPSERT_SCOPE_REQUIRED")

    def test_upsert_with_scope_predicate_is_allowed(self, guard: QueryRail) -> None:
        assert_allowed(guard, self.UPSERT + " WHERE orders.tenant_id = 1")

    def test_wrong_tenant_in_predicate_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(guard, self.UPSERT + " WHERE orders.tenant_id = 2", "SCOPE_MISMATCH")

    def test_excluded_row_does_not_count_as_scope(self, guard: QueryRail) -> None:
        # ``excluded`` is the *proposed* row, which is always in scope; it says nothing about the old row.
        assert_rejected(guard, self.UPSERT + " WHERE excluded.tenant_id = 1", "UPSERT_SCOPE_REQUIRED")

    @pytest.mark.skipif(
        not isinstance(
            sqlglot.parse_one("INSERT INTO t AS o (a) VALUES (1)", read="postgres").this, exp.Schema
        ),
        reason="older sqlglot mis-parses aliased INSERT targets (QueryRail rejects them: fails closed)",
    )
    def test_aliased_target_uses_alias_in_predicate(self, guard: QueryRail) -> None:
        sql = (
            "INSERT INTO orders AS o (tenant_id, status) VALUES (1, 'pending') "
            "ON CONFLICT (id) DO UPDATE SET status = 'cancelled' WHERE o.tenant_id = 1"
        )
        assert_allowed(guard, sql)

    def test_do_nothing_cannot_modify_rows_and_needs_no_predicate(self, guard: QueryRail) -> None:
        assert_allowed(
            guard, "INSERT INTO orders (tenant_id, status) VALUES (1, 'pending') ON CONFLICT (id) DO NOTHING"
        )

    def test_enforce_mode_adds_the_predicate(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_upsert": True}, scope_mode="enforce")
        result = guard.validate(self.UPSERT, scope=SCOPE)
        assert result.allowed and result.action == "rewrite"
        assert result.sql is not None and result.sql.endswith("WHERE orders.tenant_id = 1")

    def test_upsert_is_rejected_unless_enabled(self, make_guard: GuardFactory) -> None:
        assert_rejected(make_guard(), self.UPSERT + " WHERE orders.tenant_id = 1", "UPSERT_FORBIDDEN")

    def test_mysql_on_duplicate_key_cannot_be_scoped(self, make_guard: GuardFactory) -> None:
        guard = make_guard(dialect="mysql", safety={"allow_upsert": True})
        assert_rejected(
            guard,
            "INSERT INTO orders (tenant_id, status) VALUES (1, 'pending') "
            "ON DUPLICATE KEY UPDATE status = 'cancelled'",
            "UPSERT_SCOPE_UNENFORCEABLE",
        )


class TestJoins:
    BASE = "SELECT o.id FROM orders o {join} customers c ON o.customer_id = c.id WHERE o.tenant_id = 1 AND c.tenant_id = 1"

    @pytest.mark.parametrize("join", ["JOIN", "INNER JOIN", "LEFT JOIN", "LEFT OUTER JOIN"])
    def test_default_join_types_are_allowed(self, guard: QueryRail, join: str) -> None:
        assert_allowed(guard, self.BASE.format(join=join))

    @pytest.mark.parametrize(
        "join", ["RIGHT JOIN", "FULL OUTER JOIN", "CROSS JOIN", "LEFT SEMI JOIN", "LEFT ANTI JOIN"]
    )
    def test_other_join_types_are_rejected(self, guard: QueryRail, join: str) -> None:
        result = guard.validate(self.BASE.format(join=join), scope=SCOPE)
        assert not result.allowed
        assert "FORBIDDEN_JOIN_TYPE" in result.codes

    def test_natural_join_is_rejected(self, guard: QueryRail) -> None:
        assert_rejected(
            guard,
            "SELECT o.id FROM orders o NATURAL JOIN customers c WHERE o.tenant_id = 1 AND c.tenant_id = 1",
            "FORBIDDEN_JOIN_TYPE",
        )

    def test_join_types_can_be_extended(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allowed_join_types": frozenset({"INNER", "RIGHT"})})
        assert_allowed(guard, self.BASE.format(join="RIGHT JOIN"))
        assert_rejected(guard, self.BASE.format(join="LEFT JOIN"), "FORBIDDEN_JOIN_TYPE")

    def test_comma_join_counts_as_a_join(self, make_guard: GuardFactory) -> None:
        sql = "SELECT o.id FROM orders o, customers c WHERE o.tenant_id = 1 AND c.tenant_id = 1"
        assert_rejected(make_guard(safety={"allow_joins": False}), sql, "JOINS_FORBIDDEN")
        assert_allowed(make_guard(safety={"allow_joins": True}), sql)


class TestFunctions:
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT id FROM orders, generate_series(1, 100000000) g WHERE tenant_id = 1",
            "SELECT generate_series(1, 100000000) FROM orders WHERE tenant_id = 1",
            "SELECT pg_sleep(10) FROM orders WHERE tenant_id = 1",
            "SELECT pg_catalog.pg_sleep(10) FROM orders WHERE tenant_id = 1",
            'SELECT "pg_sleep"(10) FROM orders WHERE tenant_id = 1',
            "SELECT PG_SLEEP (10) FROM orders WHERE tenant_id = 1",
            "SELECT pg_read_file('/etc/passwd') FROM orders WHERE tenant_id = 1",
            "SELECT set_config('x', 'y', false) FROM orders WHERE tenant_id = 1",
        ],
    )
    def test_dangerous_functions_are_blocked(self, guard: QueryRail, sql: str) -> None:
        assert_rejected(guard, sql, "BLOCKED_FUNCTION")

    def test_function_allowlist(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allowed_functions": frozenset({"count"})})
        assert_allowed(guard, "SELECT COUNT(id) FROM orders WHERE tenant_id = 1")
        assert_rejected(guard, "SELECT UPPER(status) FROM orders WHERE tenant_id = 1", "FUNCTION_NOT_ALLOWED")


class TestComments:
    def test_column_named_comment_is_not_a_sql_comment(self, guard: QueryRail) -> None:
        """The ``COMMENT`` keyword token used to be mistaken for an actual comment."""
        assert_allowed(guard, "SELECT id, comment FROM customers WHERE tenant_id = 1")

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT id FROM orders WHERE tenant_id = 1 -- trailing",
            "SELECT id /* inline */ FROM orders WHERE tenant_id = 1",
            "SELECT id FROM orders WHERE tenant_id = 1 /* ' OR 1=1 -- */",
        ],
    )
    def test_real_comments_are_rejected(self, guard: QueryRail, sql: str) -> None:
        assert_rejected(guard, sql, "COMMENTS_FORBIDDEN")

    def test_comment_markers_inside_string_literals_are_fine(self, guard: QueryRail) -> None:
        assert_allowed(guard, "SELECT id FROM orders WHERE tenant_id = 1 AND status = '-- not a comment'")

    def test_comments_can_be_enabled(self, make_guard: GuardFactory) -> None:
        guard = make_guard(safety={"allow_comments": True})
        assert_allowed(guard, "SELECT id FROM orders WHERE tenant_id = 1 -- ok")
