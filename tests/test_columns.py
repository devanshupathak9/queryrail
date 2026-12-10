"""Stage 4: column allowlists, wildcard handling and INSERT / UPDATE value rules."""

from __future__ import annotations

import pytest

from queryrail import ColumnRule, GuardrailPolicy, QueryRail, SafetyPolicy, TablePolicy

SCOPE = {"tenant_id": 1}


@pytest.fixture
def guard() -> QueryRail:
    policy = GuardrailPolicy(
        tables={
            "items": TablePolicy(
                name="items",
                operations=frozenset({"SELECT", "INSERT", "UPDATE"}),
                read_columns=frozenset({"id", "tenant_id", "sku", "qty", "price", "note", "state", "owner"}),
                insert_columns=frozenset({"sku", "qty", "price", "note", "state"}),
                update_columns=frozenset({"qty", "price", "note", "state", "sku"}),
                required_insert_columns=frozenset({"sku"}),
                max_insert_rows=2,
                max_update_assignments=3,
                column_rules={
                    "sku": ColumnRule(regex=r"[A-Z]{3}-\d{3}", immutable=True),
                    "qty": ColumnRule(min_value=0, max_value=100),
                    "price": ColumnRule(min_value=0.5, max_value=99.5),
                    "note": ColumnRule(max_length=10, disallow_null=True),
                    "state": ColumnRule(allowed_values={"new", "used", 1}),
                },
            ),
            "tags": TablePolicy(
                name="tags",
                read_columns=frozenset({"id", "tenant_id", "label"}),
                allow_select_star=True,
            ),
            "readonly": TablePolicy(
                name="readonly", read_columns=frozenset({"id", "tenant_id", "secret_ok"})
            ),
        },
        safety=SafetyPolicy(allow_joins=True, allow_ctes=True, max_joins=3),
    )
    return QueryRail(policy)


def codes(guard: QueryRail, sql: str) -> list[str]:
    return guard.validate(sql, scope=SCOPE).codes


class TestSelectColumns:
    def test_qualified_and_aliased_columns(self, guard: QueryRail) -> None:
        sql = "SELECT i.id AS item_id, i.sku FROM items AS i WHERE i.tenant_id = 1 ORDER BY item_id"
        assert guard.validate(sql, scope=SCOPE).allowed

    def test_unqualified_alias_in_order_by(self, guard: QueryRail) -> None:
        sql = "SELECT qty AS q FROM items WHERE tenant_id = 1 ORDER BY q"
        assert guard.validate(sql, scope=SCOPE).allowed

    def test_unreadable_qualified_column(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_COLUMN" in codes(guard, "SELECT i.secret FROM items i WHERE i.tenant_id = 1")

    def test_select_star_per_table_opt_in(self, guard: QueryRail) -> None:
        assert guard.validate("SELECT * FROM tags WHERE tenant_id = 1", scope=SCOPE).allowed
        assert "SELECT_STAR_FORBIDDEN" in codes(guard, "SELECT * FROM items WHERE tenant_id = 1")

    def test_qualified_star(self, guard: QueryRail) -> None:
        assert guard.validate("SELECT t.* FROM tags t WHERE t.tenant_id = 1", scope=SCOPE).allowed
        assert "SELECT_STAR_FORBIDDEN" in codes(guard, "SELECT i.* FROM items i WHERE i.tenant_id = 1")

    def test_star_over_a_join_needs_every_table_to_opt_in(self, guard: QueryRail) -> None:
        sql = "SELECT * FROM tags t JOIN items i ON t.id = i.id WHERE t.tenant_id = 1 AND i.tenant_id = 1"
        assert "SELECT_STAR_FORBIDDEN" in codes(guard, sql)

    def test_cte_exposes_only_projected_columns(self, guard: QueryRail) -> None:
        ok = "WITH c AS (SELECT id, sku AS code FROM items WHERE tenant_id = 1) SELECT c.id, c.code FROM c"
        assert guard.validate(ok, scope=SCOPE).allowed
        bad = "WITH c AS (SELECT id FROM items WHERE tenant_id = 1) SELECT c.sku FROM c"
        assert "UNAUTHORIZED_COLUMN" in codes(guard, bad)

    def test_unqualified_column_across_a_join(self, guard: QueryRail) -> None:
        sql = "SELECT label, qty FROM items i JOIN tags t ON i.id = t.id WHERE i.tenant_id = 1 AND t.tenant_id = 1"
        assert guard.validate(sql, scope=SCOPE).allowed
        assert "UNAUTHORIZED_COLUMN" in codes(guard, sql.replace("label", "nope"))


class TestInsert:
    def test_valid_multi_row_insert(self, guard: QueryRail) -> None:
        sql = "INSERT INTO items (tenant_id, sku, qty) VALUES (1, 'ABC-123', 5), (1, 'DEF-456', 6)"
        assert guard.validate(sql, scope=SCOPE).allowed

    def test_columns_are_required(self, guard: QueryRail) -> None:
        assert "INSERT_COLUMNS_REQUIRED" in codes(guard, "INSERT INTO items VALUES (1, 'ABC-123')")

    def test_unauthorized_insert_column(self, guard: QueryRail) -> None:
        sql = "INSERT INTO items (tenant_id, sku, owner) VALUES (1, 'ABC-123', 'me')"
        assert "UNAUTHORIZED_INSERT_COLUMN" in codes(guard, sql)

    def test_id_column_cannot_be_set(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_INSERT_COLUMN" in codes(
            guard, "INSERT INTO items (id, tenant_id, sku) VALUES (9, 1, 'ABC-123')"
        )

    def test_required_column(self, guard: QueryRail) -> None:
        assert "MISSING_REQUIRED_COLUMN" in codes(guard, "INSERT INTO items (tenant_id, qty) VALUES (1, 5)")

    def test_too_many_rows(self, guard: QueryRail) -> None:
        rows = ", ".join(["(1, 'ABC-123')"] * 3)
        assert "TOO_MANY_INSERT_ROWS" in codes(guard, f"INSERT INTO items (tenant_id, sku) VALUES {rows}")

    def test_value_count_mismatch(self, guard: QueryRail) -> None:
        assert "INSERT_VALUE_COUNT_MISMATCH" in codes(guard, "INSERT INTO items (tenant_id, sku) VALUES (1)")

    @pytest.mark.parametrize(
        ("assignment", "code"),
        [
            ("sku = 'abc'", "VALUE_REGEX_MISMATCH"),
            ("sku = 'ABC-123x'", "VALUE_REGEX_MISMATCH"),
            ("qty = -1", "VALUE_BELOW_MIN"),
            ("qty = 101", "VALUE_ABOVE_MAX"),
            ("price = 0.1", "VALUE_BELOW_MIN"),
            ("price = 100.5", "VALUE_ABOVE_MAX"),
            ("note = 'this is far too long'", "VALUE_TOO_LONG"),
            ("note = NULL", "NULL_NOT_ALLOWED"),
            ("state = 'broken'", "VALUE_NOT_IN_ALLOWLIST"),
        ],
    )
    def test_value_rules(self, guard: QueryRail, assignment: str, code: str) -> None:
        column, value = (part.strip() for part in assignment.split("=", 1))
        columns = ["tenant_id", "sku"] if column == "sku" else ["tenant_id", "sku", column]
        values = ["1", value] if column == "sku" else ["1", "'ABC-123'", value]
        sql = f"INSERT INTO items ({', '.join(columns)}) VALUES ({', '.join(values)})"
        assert code in codes(guard, sql)

    @pytest.mark.parametrize("value", ["0", "100", "0.5", "99.5"])
    def test_numeric_boundaries_are_inclusive(self, guard: QueryRail, value: str) -> None:
        col = "price" if "." in value else "qty"
        sql = f"INSERT INTO items (tenant_id, sku, {col}) VALUES (1, 'ABC-123', {value})"
        assert guard.validate(sql, scope=SCOPE).allowed

    def test_nulls_are_fine_for_columns_without_disallow_null(self, guard: QueryRail) -> None:
        assert guard.validate(
            "INSERT INTO items (tenant_id, sku, qty) VALUES (1, 'ABC-123', NULL)", scope=SCOPE
        ).allowed

    def test_allowed_values_with_mixed_types(self, guard: QueryRail) -> None:
        sql = "INSERT INTO items (tenant_id, sku, state) VALUES (1, 'ABC-123', {})"
        assert guard.validate(sql.format("'new'"), scope=SCOPE).allowed
        assert guard.validate(sql.format("1"), scope=SCOPE).allowed
        assert "VALUE_NOT_IN_ALLOWLIST" in codes(guard, sql.format("2"))

    def test_returning_is_checked(self, guard: QueryRail) -> None:
        base = "INSERT INTO items (tenant_id, sku) VALUES (1, 'ABC-123') RETURNING {}"
        assert guard.validate(base.format("id, sku"), scope=SCOPE).allowed
        assert "UNAUTHORIZED_COLUMN" in codes(guard, base.format("secret"))
        assert "SELECT_STAR_FORBIDDEN" in codes(guard, base.format("*"))

    def test_returning_requires_select_permission(self) -> None:
        policy = GuardrailPolicy(
            tables={
                "w": TablePolicy(
                    name="w",
                    operations=frozenset({"INSERT"}),
                    read_columns=frozenset({"id"}),
                    insert_columns=frozenset({"a"}),
                )
            }
        )
        result = QueryRail(policy).validate(
            "INSERT INTO w (tenant_id, a) VALUES (1, 2) RETURNING id", scope=SCOPE
        )
        assert "OPERATION_NOT_ALLOWED" in result.codes


class TestUpdate:
    def test_valid_update(self, guard: QueryRail) -> None:
        assert guard.validate(
            "UPDATE items SET qty = 5, note = 'ok' WHERE id = 3 AND tenant_id = 1", scope=SCOPE
        ).allowed

    def test_scope_column_is_immutable(self, guard: QueryRail) -> None:
        assert "SCOPE_COLUMN_IMMUTABLE" in codes(
            guard, "UPDATE items SET tenant_id = 2 WHERE id = 3 AND tenant_id = 1"
        )

    def test_immutable_rule(self, guard: QueryRail) -> None:
        assert "IMMUTABLE_COLUMN_UPDATE" in codes(
            guard, "UPDATE items SET sku = 'XYZ-999' WHERE id = 3 AND tenant_id = 1"
        )

    def test_unauthorized_column(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_UPDATE_COLUMN" in codes(
            guard, "UPDATE items SET owner = 'me' WHERE id = 3 AND tenant_id = 1"
        )

    def test_too_many_assignments(self, guard: QueryRail) -> None:
        sql = "UPDATE items SET qty = 1, price = 1, note = 'a', state = 'new' WHERE id = 3 AND tenant_id = 1"
        assert "TOO_MANY_UPDATE_ASSIGNMENTS" in codes(guard, sql)

    def test_tuple_assignment_is_not_supported(self, guard: QueryRail) -> None:
        sql = "UPDATE items SET (qty, price) = (1, 2) WHERE id = 3 AND tenant_id = 1"
        assert not guard.validate(sql, scope=SCOPE).allowed

    def test_rhs_may_not_read_unreadable_columns(self, guard: QueryRail) -> None:
        # ``note`` has no value constraint here, so only the readability of the RHS column matters.
        policy = GuardrailPolicy(
            tables={
                "t": TablePolicy(
                    name="t",
                    operations=frozenset({"SELECT", "UPDATE"}),
                    read_columns=frozenset({"id", "tenant_id", "a"}),
                    update_columns=frozenset({"a"}),
                )
            }
        )
        result = QueryRail(policy).validate(
            "UPDATE t SET a = hidden WHERE id = 1 AND tenant_id = 1", scope=SCOPE
        )
        assert "UNAUTHORIZED_COLUMN" in result.codes

    @pytest.mark.parametrize(
        ("assignment", "code"),
        [
            ("qty = 101", "VALUE_ABOVE_MAX"),
            ("qty = -3", "VALUE_BELOW_MIN"),
            ("note = NULL", "NULL_NOT_ALLOWED"),
            ("note = 'way too long here'", "VALUE_TOO_LONG"),
            ("state = 'broken'", "VALUE_NOT_IN_ALLOWLIST"),
        ],
    )
    def test_value_rules(self, guard: QueryRail, assignment: str, code: str) -> None:
        assert code in codes(guard, f"UPDATE items SET {assignment} WHERE id = 3 AND tenant_id = 1")

    def test_where_may_only_filter_on_readable_columns(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_COLUMN" in codes(
            guard, "UPDATE items SET qty = 1 WHERE secret = 'x' AND tenant_id = 1"
        )
        assert "UNAUTHORIZED_COLUMN" in codes(
            guard, "UPDATE items SET qty = 1 WHERE items.secret = 'x' AND tenant_id = 1"
        )

    def test_where_unknown_alias(self, guard: QueryRail) -> None:
        assert "UNKNOWN_TABLE_ALIAS" in codes(
            guard, "UPDATE items SET qty = 1 WHERE zzz.id = 3 AND tenant_id = 1"
        )

    def test_update_from_join_checks_other_table_columns(self, guard: QueryRail) -> None:
        base = (
            "UPDATE items SET qty = 1 FROM tags WHERE items.id = tags.id AND items.tenant_id = 1 "
            "AND tags.tenant_id = 1 AND tags.{} = 'x'"
        )
        assert guard.validate(base.format("label"), scope=SCOPE).allowed
        assert "UNAUTHORIZED_COLUMN" in codes(guard, base.format("secret"))

    def test_update_from_requires_allow_joins(self) -> None:
        policy = GuardrailPolicy(
            tables={
                "items": TablePolicy(
                    name="items",
                    operations=frozenset({"SELECT", "UPDATE"}),
                    read_columns=frozenset({"id", "tenant_id"}),
                    update_columns=frozenset({"qty"}),
                ),
                "tags": TablePolicy(name="tags", read_columns=frozenset({"id", "tenant_id"})),
            }
        )
        sql = "UPDATE items SET qty = 1 FROM tags WHERE items.id = tags.id AND items.tenant_id = 1 AND tags.tenant_id = 1"
        assert "UPDATE_JOIN_FORBIDDEN" in QueryRail(policy).validate(sql, scope=SCOPE).codes

    def test_returning(self, guard: QueryRail) -> None:
        base = "UPDATE items SET qty = 1 WHERE id = 3 AND tenant_id = 1 RETURNING {}"
        assert guard.validate(base.format("id, qty"), scope=SCOPE).allowed
        assert "UNAUTHORIZED_COLUMN" in codes(guard, base.format("secret"))
        assert "SELECT_STAR_FORBIDDEN" in codes(guard, base.format("*"))

    def test_update_of_read_only_table(self, guard: QueryRail) -> None:
        assert "OPERATION_NOT_ALLOWED" in codes(
            guard, "UPDATE readonly SET secret_ok = 1 WHERE id = 1 AND tenant_id = 1"
        )

    def test_update_target_must_be_allowlisted(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_TABLE" in codes(guard, "UPDATE users SET a = 1 WHERE id = 1 AND tenant_id = 1")


class TestTables:
    def test_query_without_a_table(self, guard: QueryRail) -> None:
        assert "NO_TABLE_REFERENCED" in codes(guard, "SELECT 1")

    def test_insert_into_unlisted_table(self, guard: QueryRail) -> None:
        assert "UNAUTHORIZED_TABLE" in codes(guard, "INSERT INTO nope (tenant_id, a) VALUES (1, 2)")

    def test_insert_into_select_only_table(self, guard: QueryRail) -> None:
        assert "OPERATION_NOT_ALLOWED" in codes(guard, "INSERT INTO tags (tenant_id, label) VALUES (1, 'x')")

    def test_subquery_tables_are_checked(self) -> None:
        policy = GuardrailPolicy(
            tables={"a": TablePolicy(name="a", read_columns=frozenset({"id", "tenant_id"}))},
            safety=SafetyPolicy(allow_subqueries=True),
        )
        sql = "SELECT id FROM a WHERE tenant_id = 1 AND id IN (SELECT id FROM secrets WHERE tenant_id = 1)"
        assert "UNAUTHORIZED_TABLE" in QueryRail(policy).validate(sql, scope=SCOPE).codes

    def test_write_only_table_cannot_be_read(self) -> None:
        policy = GuardrailPolicy(
            tables={
                "sink": TablePolicy(
                    name="sink",
                    operations=frozenset({"INSERT"}),
                    insert_columns=frozenset({"a"}),
                    read_columns=frozenset({"id", "tenant_id", "a"}),
                )
            }
        )
        result = QueryRail(policy).validate("SELECT a FROM sink WHERE tenant_id = 1", scope=SCOPE)
        assert "OPERATION_NOT_ALLOWED" in result.codes


class TestPrimaryKeyRule:
    @pytest.fixture
    def guard(self) -> QueryRail:
        policy = GuardrailPolicy(
            tables={
                "items": TablePolicy(
                    name="items",
                    operations=frozenset({"SELECT", "UPDATE"}),
                    read_columns=frozenset({"id", "tenant_id", "qty"}),
                    update_columns=frozenset({"qty"}),
                    require_primary_key_on_update=True,
                )
            }
        )
        return QueryRail(policy)

    @pytest.mark.parametrize(
        "where", ["id = 1 AND tenant_id = 1", "id IN (1, 2) AND tenant_id = 1", "(id = 1) AND tenant_id = 1"]
    )
    def test_literal_primary_key_filters(self, guard: QueryRail, where: str) -> None:
        assert guard.validate(f"UPDATE items SET qty = 1 WHERE {where}", scope=SCOPE).allowed

    @pytest.mark.parametrize(
        "where",
        [
            "tenant_id = 1",
            "id > 1 AND tenant_id = 1",
            "id = qty AND tenant_id = 1",
            "(id = 1 OR qty = 2) AND tenant_id = 1",
        ],
    )
    def test_missing_or_non_literal_primary_key(self, guard: QueryRail, where: str) -> None:
        assert "MISSING_PRIMARY_KEY_FILTER" in codes(guard, f"UPDATE items SET qty = 1 WHERE {where}")
