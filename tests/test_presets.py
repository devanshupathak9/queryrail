"""Preset policy builders."""

from __future__ import annotations

from typing import ClassVar

import pytest

from queryrail import QueryRail, TablePolicy, scoped_crud_policy, strict_read_only_policy

SCOPE = {"tenant_id": 7}


class TestStrictReadOnly:
    @pytest.fixture
    def guard(self) -> QueryRail:
        return QueryRail(strict_read_only_policy({"orders": ["id", "tenant_id", "status"]}, max_limit=50))

    def test_scoped_limited_select_is_allowed(self, guard: QueryRail) -> None:
        assert guard.validate("SELECT id FROM orders WHERE tenant_id = 7 LIMIT 5", scope=SCOPE).allowed

    @pytest.mark.parametrize(
        ("sql", "code"),
        [
            ("SELECT id FROM orders WHERE tenant_id = 7", "MISSING_LIMIT"),
            ("SELECT id FROM orders WHERE tenant_id = 7 LIMIT 500", "LIMIT_EXCEEDED"),
            ("SELECT id FROM orders LIMIT 5", "MISSING_SCOPE_FILTER"),
            ("UPDATE orders SET status = 'x' WHERE id = 1 AND tenant_id = 7", "OPERATION_NOT_ALLOWED"),
            ("INSERT INTO orders (tenant_id, status) VALUES (7, 'x')", "OPERATION_NOT_ALLOWED"),
            ("SELECT id FROM users WHERE tenant_id = 7 LIMIT 5", "UNAUTHORIZED_TABLE"),
            (
                "SELECT id FROM orders WHERE tenant_id = 7 AND id IN (SELECT id FROM orders) LIMIT 5",
                "SUBQUERIES_FORBIDDEN",
            ),
        ],
    )
    def test_rejections(self, guard: QueryRail, sql: str, code: str) -> None:
        result = guard.validate(sql, scope=SCOPE)
        assert not result.allowed and code in result.codes

    def test_joins_are_opt_in(self) -> None:
        sql = (
            "SELECT o.id FROM orders o JOIN orders p ON o.id = p.id "
            "WHERE o.tenant_id = 7 AND p.tenant_id = 7 LIMIT 5"
        )
        tables = {"orders": ["id", "tenant_id"]}
        assert not QueryRail(strict_read_only_policy(tables)).validate(sql, scope=SCOPE).allowed
        assert QueryRail(strict_read_only_policy(tables, allow_joins=True)).validate(sql, scope=SCOPE).allowed

    def test_unscoped_variant(self) -> None:
        guard = QueryRail(strict_read_only_policy({"countries": ["code"]}, scope_column=None))
        assert guard.validate("SELECT code FROM countries LIMIT 5").allowed


class TestScopedCrud:
    TABLES: ClassVar[dict[str, TablePolicy]] = {
        "orders": TablePolicy(
            name="orders",
            operations=frozenset({"SELECT", "UPDATE"}),
            read_columns=frozenset({"id", "tenant_id", "status"}),
            update_columns=frozenset({"status"}),
        )
    }

    def test_defaults_inject_limit_and_require_scope(self) -> None:
        guard = QueryRail(scoped_crud_policy(self.TABLES, max_limit=100))
        result = guard.validate("SELECT id FROM orders WHERE tenant_id = 7", scope=SCOPE)
        assert result.allowed and result.action == "rewrite"
        assert result.sql is not None and result.sql.endswith("LIMIT 100")
        assert not guard.validate("SELECT id FROM orders", scope=SCOPE).allowed

    def test_update_is_allowed_with_scope(self) -> None:
        guard = QueryRail(scoped_crud_policy(self.TABLES))
        assert guard.validate(
            "UPDATE orders SET status = 'x' WHERE id = 1 AND tenant_id = 7", scope=SCOPE
        ).allowed

    def test_enforce_scope_rewrites_queries(self) -> None:
        guard = QueryRail(scoped_crud_policy(self.TABLES, enforce_scope=True))
        result = guard.validate("SELECT id FROM orders", scope=SCOPE)
        assert result.allowed
        assert result.sql is not None and "tenant_id = 7" in result.sql

    def test_ctes_are_allowed_but_not_subqueries(self) -> None:
        guard = QueryRail(scoped_crud_policy(self.TABLES))
        cte = "WITH o AS (SELECT id FROM orders WHERE tenant_id = 7) SELECT id FROM o"
        assert guard.validate(cte, scope=SCOPE).allowed
        sub = (
            "SELECT id FROM orders WHERE tenant_id = 7 AND id IN (SELECT id FROM orders WHERE tenant_id = 7)"
        )
        assert "SUBQUERIES_FORBIDDEN" in guard.validate(sub, scope=SCOPE).codes

    def test_custom_scope_column(self) -> None:
        tables = {"t": TablePolicy(name="t", read_columns=frozenset({"id", "org_id"}))}
        guard = QueryRail(scoped_crud_policy(tables, scope_column="org_id"))
        assert guard.validate("SELECT id FROM t WHERE org_id = 3", scope={"org_id": 3}).allowed
