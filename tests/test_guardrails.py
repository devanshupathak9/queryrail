"""End-to-end tests for the six-stage QueryRail pipeline."""

from __future__ import annotations

import json

from queryrail import (
    ColumnRule,
    GuardrailPolicy,
    QueryRail,
    SafetyPolicy,
    TablePolicy,
    scoped_crud_policy,
    strict_read_only_policy,
)
from queryrail.cli import main as cli_main


def make_default_guard(
    *,
    scope_mode: str = "strict",
    auto_inject_scope_on_insert: bool = False,
    allow_joins: bool = False,
    allow_ctes: bool = False,
    allow_subqueries: bool = False,
    require_limit: bool = True,
    auto_limit: bool = False,
    max_limit: int = 100,
) -> QueryRail:
    policy = GuardrailPolicy(
        dialect="postgres",
        scope_column="tenant_id",
        scope_mode=scope_mode,  # type: ignore[arg-type]
        auto_inject_scope_on_insert=auto_inject_scope_on_insert,
        tables={
            "orders": TablePolicy(
                name="orders",
                operations=frozenset({"SELECT", "UPDATE"}),
                read_columns=frozenset({"id", "tenant_id", "customer_id", "status", "total_amount", "notes"}),
                update_columns=frozenset({"status", "notes", "total_amount"}),
                require_primary_key_on_update=True,
                max_update_assignments=2,
                column_rules={
                    "status": ColumnRule(allowed_values={"pending", "confirmed", "cancelled"}),
                    "notes": ColumnRule(max_length=100, disallow_null=True),
                    "total_amount": ColumnRule(min_value=0, max_value=10000),
                },
            ),
            "customers": TablePolicy(
                name="customers",
                operations=frozenset({"SELECT"}),
                read_columns=frozenset({"id", "tenant_id", "name", "tier"}),
            ),
            "audit_notes": TablePolicy(
                name="audit_notes",
                operations=frozenset({"SELECT", "INSERT"}),
                read_columns=frozenset({"id", "tenant_id", "title", "severity", "ref_code"}),
                insert_columns=frozenset({"title", "severity", "ref_code"}),
                required_insert_columns=frozenset({"title", "severity"}),
                max_insert_rows=2,
                column_rules={
                    "title": ColumnRule(max_length=80, disallow_null=True),
                    "severity": ColumnRule(allowed_values={"low", "medium", "high"}),
                    "ref_code": ColumnRule(regex=r"REF-[0-9]{4}"),
                },
            ),
            "countries": TablePolicy(
                name="countries",
                operations=frozenset({"SELECT"}),
                read_columns=frozenset({"code", "name"}),
                require_scope=False,
            ),
        },
        safety=SafetyPolicy(
            allow_joins=allow_joins,
            max_joins=2,
            allowed_join_types=frozenset({"INNER", "LEFT", ""}),
            allow_ctes=allow_ctes,
            allow_subqueries=allow_subqueries,
            max_subquery_depth=1,
            require_limit=require_limit,
            auto_limit=auto_limit,
            max_limit=max_limit,
        ),
    )
    return QueryRail(policy)


def _codes(result) -> set[str]:
    return {v.code for v in result.violations}


# ---------------------------------------------------------------------------
# Stage 1: Parser
# ---------------------------------------------------------------------------


def test_stage1_empty_and_syntax_error():
    guard = make_default_guard()
    r1 = guard.validate("   ", scope={"tenant_id": 42})
    assert not r1.allowed
    assert "EMPTY_SQL" in _codes(r1)

    r2 = guard.validate("SELECT FROM WHERE ???", scope={"tenant_id": 42})
    assert not r2.allowed
    assert "PARSE_ERROR" in _codes(r2)


def test_stage1_blocks_stacked_statements_and_comments():
    guard = make_default_guard()
    stacked = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 LIMIT 10; DROP TABLE orders;",
        scope={"tenant_id": 42},
    )
    assert not stacked.allowed
    assert "MULTI_STATEMENT" in _codes(stacked)

    commented = guard.validate(
        "SELECT id FROM orders /* bypass */ WHERE tenant_id = 42 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not commented.allowed
    assert "COMMENTS_FORBIDDEN" in _codes(commented)


# ---------------------------------------------------------------------------
# Stage 2: Statement Validation
# ---------------------------------------------------------------------------


def test_stage2_blocks_destructive_and_unsafe_statements():
    guard = make_default_guard()
    for sql in [
        "DELETE FROM orders WHERE id = 1 AND tenant_id = 42",
        "DROP TABLE orders",
        "ALTER TABLE orders ADD COLUMN evil TEXT",
        "TRUNCATE TABLE orders",
        "CREATE TABLE evil (id INT)",
    ]:
        res = guard.validate(sql, scope={"tenant_id": 42})
        assert not res.allowed
        assert "FORBIDDEN_STATEMENT" in _codes(res)


def test_stage2_blocks_select_into_locking_union_insert_select_and_upsert():
    guard = make_default_guard()

    r_into = guard.validate(
        "SELECT id INTO evil_tbl FROM orders WHERE tenant_id = 42 LIMIT 5",
        scope={"tenant_id": 42},
    )
    assert not r_into.allowed
    assert "SELECT_INTO_FORBIDDEN" in _codes(r_into)

    r_lock = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 LIMIT 5 FOR UPDATE",
        scope={"tenant_id": 42},
    )
    assert not r_lock.allowed
    assert "LOCKING_CLAUSE_FORBIDDEN" in _codes(r_lock)

    r_union = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 UNION SELECT id FROM customers WHERE tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not r_union.allowed
    assert "UNION_FORBIDDEN" in _codes(r_union)

    r_ins_sel = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity) SELECT tenant_id, status, 'low' FROM orders WHERE tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not r_ins_sel.allowed
    assert "INSERT_SELECT_FORBIDDEN" in _codes(r_ins_sel)

    r_upsert = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity) VALUES (42, 'A', 'low') ON CONFLICT (id) DO UPDATE SET title = 'B'",
        scope={"tenant_id": 42},
    )
    assert not r_upsert.allowed
    assert "UPSERT_FORBIDDEN" in _codes(r_upsert)


def test_stage2_blocks_update_without_where():
    guard = make_default_guard()
    res = guard.validate("UPDATE orders SET status = 'cancelled'", scope={"tenant_id": 42})
    assert not res.allowed
    assert "MISSING_WHERE" in _codes(res)


# ---------------------------------------------------------------------------
# Stage 3: Table Validation & Per-Table Operation Matrix
# ---------------------------------------------------------------------------


def test_stage3_enforces_table_allowlist_and_operation_matrix():
    guard = make_default_guard()

    # Unknown table
    r_unknown = guard.validate(
        "SELECT id FROM users WHERE tenant_id = 42 LIMIT 5",
        scope={"tenant_id": 42},
    )
    assert not r_unknown.allowed
    assert "UNAUTHORIZED_TABLE" in _codes(r_unknown)

    # UPDATE on read-only table
    r_upd_ro = guard.validate(
        "UPDATE customers SET name = 'Hacker' WHERE id = 1 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not r_upd_ro.allowed
    assert "OPERATION_NOT_ALLOWED" in _codes(r_upd_ro)

    # INSERT on SELECT+UPDATE only table
    r_ins_orders = guard.validate(
        "INSERT INTO orders (tenant_id, status) VALUES (42, 'pending')",
        scope={"tenant_id": 42},
    )
    assert not r_ins_orders.allowed
    assert "OPERATION_NOT_ALLOWED" in _codes(r_ins_orders)


def test_stage3_cte_validates_underlying_physical_tables():
    guard = make_default_guard(allow_ctes=True, require_limit=False)
    ok = guard.validate(
        "WITH o AS (SELECT id, status FROM orders WHERE tenant_id = 42) SELECT id, status FROM o",
        scope={"tenant_id": 42},
    )
    assert ok.allowed, ok.summary()

    bad = guard.validate(
        "WITH s AS (SELECT id FROM secrets WHERE tenant_id = 42) SELECT id FROM s",
        scope={"tenant_id": 42},
    )
    assert not bad.allowed
    assert "UNAUTHORIZED_TABLE" in _codes(bad)


# ---------------------------------------------------------------------------
# Stage 4: Column Validation & Write Value Constraints
# ---------------------------------------------------------------------------


def test_stage4_blocks_select_star_but_allows_count_star():
    guard = make_default_guard()
    star = guard.validate("SELECT * FROM orders WHERE tenant_id = 42 LIMIT 10", scope={"tenant_id": 42})
    assert not star.allowed
    assert "SELECT_STAR_FORBIDDEN" in _codes(star)

    alias_star = guard.validate(
        "SELECT o.* FROM orders o WHERE o.tenant_id = 42 LIMIT 10", scope={"tenant_id": 42}
    )
    assert not alias_star.allowed
    assert "SELECT_STAR_FORBIDDEN" in _codes(alias_star)

    count_star = guard.validate(
        "SELECT COUNT(*) AS cnt FROM orders WHERE tenant_id = 42 LIMIT 1",
        scope={"tenant_id": 42},
    )
    assert count_star.allowed, count_star.summary()


def test_stage4_select_and_order_alias_column_checks():
    guard = make_default_guard()
    bad_col = guard.validate(
        "SELECT id, password_hash FROM orders WHERE tenant_id = 42 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not bad_col.allowed
    assert "UNAUTHORIZED_COLUMN" in _codes(bad_col)

    ok_alias = guard.validate(
        "SELECT status, SUM(total_amount) AS rev FROM orders WHERE tenant_id = 42 GROUP BY status ORDER BY rev DESC LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert ok_alias.allowed, ok_alias.summary()


def test_stage4_update_column_allowlist_scope_immutability_and_rules():
    guard = make_default_guard()

    # Valid UPDATE
    ok = guard.validate(
        "UPDATE orders SET status = 'confirmed', notes = 'Verified' WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert ok.allowed, ok.summary()
    assert ok.operation == "UPDATE"

    # Cannot mutate scope column
    mut_scope = guard.validate(
        "UPDATE orders SET tenant_id = 99 WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not mut_scope.allowed
    assert "SCOPE_COLUMN_IMMUTABLE" in _codes(mut_scope)

    # Cannot update read-only column customer_id
    ro_col = guard.validate(
        "UPDATE orders SET customer_id = 999 WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not ro_col.allowed
    assert "UNAUTHORIZED_UPDATE_COLUMN" in _codes(ro_col)

    # ColumnRule enum check + numeric min/max + disallow_null + max_update_assignments
    bad_enum = guard.validate(
        "UPDATE orders SET status = 'free_forever' WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not bad_enum.allowed
    assert "VALUE_NOT_IN_ALLOWLIST" in _codes(bad_enum)

    bad_neg = guard.validate(
        "UPDATE orders SET total_amount = -50 WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not bad_neg.allowed
    assert "VALUE_BELOW_MIN" in _codes(bad_neg)

    bad_null = guard.validate(
        "UPDATE orders SET notes = NULL WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not bad_null.allowed
    assert "NULL_NOT_ALLOWED" in _codes(bad_null)

    too_many = guard.validate(
        "UPDATE orders SET status = 'confirmed', notes = 'ok', total_amount = 10 WHERE id = 7 AND tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not too_many.allowed
    assert "TOO_MANY_UPDATE_ASSIGNMENTS" in _codes(too_many)


def test_stage4_insert_constraints_required_columns_rows_and_regex():
    guard = make_default_guard()

    ok = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity, ref_code) VALUES (42, 'Check', 'high', 'REF-1234')",
        scope={"tenant_id": 42},
    )
    assert ok.allowed, ok.summary()

    # Missing explicit column list
    no_cols = guard.validate(
        "INSERT INTO audit_notes VALUES (1, 42, 'Check', 'high', 'REF-1234')",
        scope={"tenant_id": 42},
    )
    assert not no_cols.allowed
    assert "INSERT_COLUMNS_REQUIRED" in _codes(no_cols)

    # Cannot explicitly supply id (not in insert_columns)
    set_id = guard.validate(
        "INSERT INTO audit_notes (id, tenant_id, title, severity) VALUES (999, 42, 'Check', 'low')",
        scope={"tenant_id": 42},
    )
    assert not set_id.allowed
    assert "UNAUTHORIZED_INSERT_COLUMN" in _codes(set_id)

    # Missing required column 'severity'
    missing_req = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title) VALUES (42, 'Check')",
        scope={"tenant_id": 42},
    )
    assert not missing_req.allowed
    assert "MISSING_REQUIRED_COLUMN" in _codes(missing_req)

    # Bad regex
    bad_regex = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity, ref_code) VALUES (42, 'Check', 'low', 'INVALID')",
        scope={"tenant_id": 42},
    )
    assert not bad_regex.allowed
    assert "VALUE_REGEX_MISMATCH" in _codes(bad_regex)

    # Too many rows (>2)
    many_rows = guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity) VALUES (42, 'A', 'low'), (42, 'B', 'low'), (42, 'C', 'low')",
        scope={"tenant_id": 42},
    )
    assert not many_rows.allowed
    assert "TOO_MANY_INSERT_ROWS" in _codes(many_rows)


# ---------------------------------------------------------------------------
# Stage 5: ID / Scope Validation & Enforce Mode
# ---------------------------------------------------------------------------


def test_stage5_fails_closed_when_runtime_scope_missing():
    guard = make_default_guard()
    res = guard.validate("SELECT id FROM orders WHERE tenant_id = 42 LIMIT 10", scope=None)
    assert not res.allowed
    assert "MISSING_RUNTIME_SCOPE" in _codes(res)


def test_stage5_blocks_missing_scope_disjunction_and_mismatch():
    guard = make_default_guard()

    missing = guard.validate(
        "SELECT id FROM orders WHERE status = 'pending' LIMIT 10", scope={"tenant_id": 42}
    )
    assert not missing.allowed
    assert "MISSING_SCOPE_FILTER" in _codes(missing)

    or_bypass = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 OR status = 'pending' LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not or_bypass.allowed
    assert "SCOPE_DISJUNCTION_BYPASS" in _codes(or_bypass)

    wrong_id = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 999 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not wrong_id.allowed
    assert "SCOPE_MISMATCH" in _codes(wrong_id)

    in_bypass = guard.validate(
        "SELECT id FROM orders WHERE tenant_id IN (42, 999) LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not in_bypass.allowed
    assert "SCOPE_MISMATCH" in _codes(in_bypass)


def test_stage5_requires_primary_key_on_update_when_configured():
    guard = make_default_guard()
    bulk = guard.validate(
        "UPDATE orders SET status = 'cancelled' WHERE tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not bulk.allowed
    assert "MISSING_PRIMARY_KEY_FILTER" in _codes(bulk)


def test_stage5_insert_scope_validation_and_auto_inject():
    strict_guard = make_default_guard()
    mismatch = strict_guard.validate(
        "INSERT INTO audit_notes (tenant_id, title, severity) VALUES (99, 'Hijack', 'low')",
        scope={"tenant_id": 42},
    )
    assert not mismatch.allowed
    assert "SCOPE_MISMATCH_ON_INSERT" in _codes(mismatch)

    missing = strict_guard.validate(
        "INSERT INTO audit_notes (title, severity) VALUES ('NoTenant', 'low')",
        scope={"tenant_id": 42},
    )
    assert not missing.allowed
    assert "MISSING_SCOPE_ON_INSERT" in _codes(missing)

    enforce_guard = make_default_guard(scope_mode="enforce", auto_inject_scope_on_insert=True)
    injected = enforce_guard.validate(
        "INSERT INTO audit_notes (title, severity) VALUES ('AutoScoped', 'medium')",
        scope={"tenant_id": 42},
    )
    assert injected.allowed, injected.summary()
    assert injected.action == "rewrite"
    assert "tenant_id" in injected.sql.lower()
    assert "42" in injected.sql


def test_stage5_enforce_mode_rewrites_select_and_allows_unscoped_lookup_table():
    guard = make_default_guard(scope_mode="enforce", auto_limit=True)

    rewritten = guard.validate("SELECT id, status FROM orders", scope={"tenant_id": 42})
    assert rewritten.allowed, rewritten.summary()
    assert rewritten.action == "rewrite"
    assert "tenant_id = 42" in rewritten.sql.lower()
    assert "limit 100" in rewritten.sql.lower()

    public_tbl = guard.validate("SELECT code, name FROM countries LIMIT 10", scope={"tenant_id": 42})
    assert public_tbl.allowed, public_tbl.summary()
    assert public_tbl.action == "allow"


def test_stage5_multi_table_join_requires_scope_on_each_scoped_table():
    guard = make_default_guard(allow_joins=True)

    missing_second_scope = guard.validate(
        "SELECT o.id, c.name FROM orders o INNER JOIN customers c ON o.customer_id = c.id WHERE o.tenant_id = 42 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not missing_second_scope.allowed
    assert "MISSING_SCOPE_FILTER" in _codes(missing_second_scope)

    ok = guard.validate(
        "SELECT o.id, c.name FROM orders o INNER JOIN customers c ON o.customer_id = c.id WHERE o.tenant_id = 42 AND c.tenant_id = 42 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert ok.allowed, ok.summary()


# ---------------------------------------------------------------------------
# Stage 6: Safety & Complexity Validation
# ---------------------------------------------------------------------------


def test_stage6_blocks_dangerous_functions_tautologies_joins_and_limits():
    guard = make_default_guard()

    sleep_res = guard.validate(
        "SELECT id, pg_sleep(10) FROM orders WHERE tenant_id = 42 LIMIT 5",
        scope={"tenant_id": 42},
    )
    assert not sleep_res.allowed
    assert "BLOCKED_FUNCTION" in _codes(sleep_res)

    taut_res = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 AND 1 = 1 LIMIT 5",
        scope={"tenant_id": 42},
    )
    assert not taut_res.allowed
    assert "TAUTOLOGY_DETECTED" in _codes(taut_res)

    no_limit = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42",
        scope={"tenant_id": 42},
    )
    assert not no_limit.allowed
    assert "MISSING_LIMIT" in _codes(no_limit)

    over_limit = guard.validate(
        "SELECT id FROM orders WHERE tenant_id = 42 LIMIT 9999",
        scope={"tenant_id": 42},
    )
    assert not over_limit.allowed
    assert "LIMIT_EXCEEDED" in _codes(over_limit)


def test_stage6_blocks_cross_join_subquery_depth_and_function_allowlist():
    guard = make_default_guard(allow_joins=True, allow_subqueries=True)
    cross = guard.validate(
        "SELECT o.id, c.name FROM orders o CROSS JOIN customers c WHERE o.tenant_id = 42 AND c.tenant_id = 42 LIMIT 10",
        scope={"tenant_id": 42},
    )
    assert not cross.allowed
    assert "FORBIDDEN_JOIN_TYPE" in _codes(cross)

    deep_sub = guard.validate(
        (
            "SELECT id FROM orders WHERE tenant_id = 42 AND customer_id IN ("
            "SELECT id FROM customers WHERE tenant_id = 42 AND id IN ("
            "SELECT customer_id FROM orders WHERE tenant_id = 42)) LIMIT 10"
        ),
        scope={"tenant_id": 42},
    )
    assert not deep_sub.allowed
    assert "SUBQUERY_DEPTH_EXCEEDED" in _codes(deep_sub)

    strict_fn_policy = strict_read_only_policy(
        {"orders": ["id", "tenant_id", "total_amount"]},
        scope_column="tenant_id",
    )
    strict_fn_policy.safety.allowed_functions = frozenset({"COUNT", "SUM"})
    fn_guard = QueryRail(strict_fn_policy)
    bad_fn = fn_guard.validate(
        "SELECT AVG(total_amount) FROM orders WHERE tenant_id = 42 LIMIT 1",
        scope={"tenant_id": 42},
    )
    assert not bad_fn.allowed
    assert "FUNCTION_NOT_ALLOWED" in _codes(bad_fn)


# ---------------------------------------------------------------------------
# Serialization, Presets, and CLI
# ---------------------------------------------------------------------------


def test_policy_json_roundtrip_and_cli(tmp_path):
    crud = scoped_crud_policy(
        {
            "notes": TablePolicy(
                name="notes",
                operations=frozenset({"SELECT", "INSERT"}),
                read_columns=frozenset({"id", "tenant_id", "body"}),
                insert_columns=frozenset({"body"}),
            )
        }
    )
    payload = crud.to_dict()
    restored = GuardrailPolicy.from_dict(payload)
    assert restored.to_dict() == payload

    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(payload), encoding="utf-8")

    exit_ok = cli_main(
        [
            "check",
            "--policy",
            str(policy_file),
            "--sql",
            "INSERT INTO notes (tenant_id, body) VALUES (7, 'hello')",
            "--scope",
            "tenant_id=7",
        ]
    )
    assert exit_ok == 0

    exit_fail = cli_main(
        [
            "check",
            "--policy",
            str(policy_file),
            "--sql",
            "DELETE FROM notes WHERE tenant_id = 7",
            "--scope",
            "tenant_id=7",
        ]
    )
    assert exit_fail == 1
