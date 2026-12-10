"""Policy models: validation, normalisation and (de)serialisation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from queryrail import (
    DEFAULT_BLOCKED_FUNCTIONS,
    ColumnRule,
    GuardrailPolicy,
    GuardrailResult,
    QueryRail,
    SafetyPolicy,
    StageReport,
    TablePolicy,
    Violation,
)

from .conftest import build_policy


class TestColumnRule:
    def test_allowed_values_are_frozen(self) -> None:
        rule = ColumnRule(allowed_values=["a", "b"])  # type: ignore[arg-type]
        assert rule.allowed_values == frozenset({"a", "b"})

    def test_invalid_regex_fails_at_construction(self) -> None:
        with pytest.raises(ValueError, match="invalid"):
            ColumnRule(regex="(unclosed")

    def test_inverted_bounds_fail(self) -> None:
        with pytest.raises(ValueError, match="min_value"):
            ColumnRule(min_value=10, max_value=1)

    def test_negative_max_length_fails(self) -> None:
        with pytest.raises(ValueError, match="max_length"):
            ColumnRule(max_length=-1)

    @pytest.mark.parametrize(
        ("rule", "constrains"),
        [
            (ColumnRule(), False),
            (ColumnRule(immutable=True), False),
            (ColumnRule(allow_non_literal=True), False),
            (ColumnRule(allowed_values={"x"}), True),
            (ColumnRule(min_value=0), True),
            (ColumnRule(max_value=0), True),
            (ColumnRule(max_length=3), True),
            (ColumnRule(regex="a+"), True),
            (ColumnRule(disallow_null=True), True),
        ],
    )
    def test_constrains_value(self, rule: ColumnRule, constrains: bool) -> None:
        assert rule.constrains_value is constrains

    def test_roundtrip(self) -> None:
        rule = ColumnRule(allowed_values={"b", "a"}, min_value=1, regex="x+", immutable=True)
        assert ColumnRule.from_dict(rule.to_dict()) == rule

    def test_unknown_key_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="allowed_value"):
            ColumnRule.from_dict({"allowed_value": ["x"]})


class TestTablePolicy:
    def test_normalises_names_operations_and_columns(self) -> None:
        policy = TablePolicy(
            name="  Orders ",
            operations=frozenset({"select", " Update "}),
            read_columns=frozenset({"ID", " Status "}),
            primary_key="ID",
            scope_column=" Tenant_ID",
            column_rules={"Status": ColumnRule(max_length=3)},
        )
        assert policy.name == "orders"
        assert policy.operations == {"SELECT", "UPDATE"}
        assert policy.read_columns == {"id", "status"}
        assert policy.primary_key == "id"
        assert policy.scope_column == "tenant_id"
        assert set(policy.column_rules) == {"status"}

    def test_unsupported_operation(self) -> None:
        with pytest.raises(ValueError, match="DELETE"):
            TablePolicy(name="t", operations=frozenset({"SELECT", "DELETE"}))

    def test_empty_name(self) -> None:
        with pytest.raises(ValueError, match="name"):
            TablePolicy(name="  ")

    @pytest.mark.parametrize("field", ["max_insert_rows", "max_update_assignments"])
    def test_limits_must_be_positive(self, field: str) -> None:
        with pytest.raises(ValueError, match="must be >= 1"):
            TablePolicy(name="t", **{field: 0})

    def test_allows_operation_and_allowed_columns(self) -> None:
        policy = TablePolicy(
            name="t",
            operations=frozenset({"SELECT", "INSERT"}),
            read_columns=frozenset({"a"}),
            insert_columns=frozenset({"b"}),
            update_columns=frozenset({"c"}),
        )
        assert policy.allows_operation("select")
        assert not policy.allows_operation("UPDATE")
        assert policy.allowed_columns_for("SELECT") == {"a"}
        assert policy.allowed_columns_for("insert") == {"b"}
        assert policy.allowed_columns_for("UPDATE") == {"c"}
        assert policy.allowed_columns_for("DELETE") == frozenset()

    def test_unknown_key_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="read_column"):
            TablePolicy.from_dict("t", {"read_column": ["id"]})

    def test_from_dict_accepts_prebuilt_rules(self) -> None:
        policy = TablePolicy.from_dict("t", {"column_rules": {"a": ColumnRule(max_length=1)}})
        assert policy.column_rules["a"].max_length == 1


class TestSafetyPolicy:
    def test_defaults_are_restrictive(self) -> None:
        safety = SafetyPolicy()
        assert not safety.allow_joins
        assert not safety.allow_subqueries
        assert not safety.allow_ctes
        assert not safety.allow_unions
        assert not safety.allow_comments
        assert not safety.allow_upsert
        assert safety.block_tautologies
        assert safety.blocked_functions == DEFAULT_BLOCKED_FUNCTIONS

    def test_normalises_function_and_join_names(self) -> None:
        safety = SafetyPolicy(
            allowed_functions=frozenset({"count", " Sum"}),
            blocked_functions=frozenset({"pg_sleep"}),
            allowed_join_types=frozenset({"left", ""}),
        )
        assert safety.allowed_functions == {"COUNT", "SUM"}
        assert safety.blocked_functions == {"PG_SLEEP"}
        assert safety.allowed_join_types == {"LEFT", ""}

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_limit": 0},
            {"max_sql_length": 0},
            {"max_joins": -1},
            {"max_subquery_depth": -1},
            {"max_ast_nodes": -1},
            {"max_where_predicates": -1},
        ],
    )
    def test_invalid_numbers(self, kwargs: dict[str, int]) -> None:
        with pytest.raises(ValueError, match="must be"):
            SafetyPolicy(**kwargs)

    def test_none_disables_limits(self) -> None:
        safety = SafetyPolicy(max_limit=None, max_sql_length=None)
        assert safety.max_limit is None and safety.max_sql_length is None

    def test_roundtrip_and_unknown_key(self) -> None:
        safety = SafetyPolicy(allowed_functions=frozenset({"COUNT"}), max_limit=None, auto_limit=True)
        assert SafetyPolicy.from_dict(safety.to_dict()) == safety
        with pytest.raises(ValueError, match="allow_join"):
            SafetyPolicy.from_dict({"allow_join": True})

    def test_blocklist_covers_core_dangerous_functions(self) -> None:
        for name in ("PG_SLEEP", "PG_READ_FILE", "LOAD_FILE", "XP_CMDSHELL", "DBLINK", "GENERATE_SERIES"):
            assert name in DEFAULT_BLOCKED_FUNCTIONS


class TestGuardrailPolicy:
    def test_table_keys_are_normalised(self) -> None:
        policy = GuardrailPolicy(tables={" Orders ": TablePolicy(name="orders")})
        assert list(policy.tables) == ["orders"]

    def test_scope_mode_is_validated(self) -> None:
        with pytest.raises(ValueError, match="scope_mode"):
            GuardrailPolicy(tables={}, scope_mode="lenient")  # type: ignore[arg-type]

    def test_unknown_dialect_is_rejected_early(self) -> None:
        with pytest.raises(ValueError, match="dialect"):
            GuardrailPolicy(tables={}, dialect="not-a-database")

    @pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite", "tsql", "bigquery", "snowflake"])
    def test_common_dialects_are_accepted(self, dialect: str) -> None:
        assert GuardrailPolicy(tables={}, dialect=dialect).dialect == dialect

    def test_resolve_scope_column(self) -> None:
        policy = GuardrailPolicy(
            tables={
                "a": TablePolicy(name="a"),
                "b": TablePolicy(name="b", scope_column="org_id"),
                "c": TablePolicy(name="c", require_scope=False),
            },
            scope_column="Tenant_ID",
        )
        assert policy.resolve_scope_column("a") == "tenant_id"
        assert policy.resolve_scope_column("B") == "org_id"
        assert policy.resolve_scope_column("c") is None
        assert policy.resolve_scope_column("unknown") == "tenant_id"

    def test_no_global_scope_column(self) -> None:
        policy = GuardrailPolicy(tables={"a": TablePolicy(name="a")}, scope_column=None)
        assert policy.resolve_scope_column("a") is None

    def test_allowed_schemas_are_normalised(self) -> None:
        policy = GuardrailPolicy(tables={}, allowed_schemas=frozenset({" Public "}))
        assert policy.allowed_schemas == {"public"}

    def test_unknown_policy_key_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="scope_colum"):
            GuardrailPolicy.from_dict({"tables": {}, "scope_colum": "tenant_id"})

    def test_roundtrip_through_dict_and_json(self) -> None:
        policy = build_policy(allowed_schemas=frozenset({"public"}), scope_mode="enforce")
        assert GuardrailPolicy.from_dict(policy.to_dict()).to_dict() == policy.to_dict()
        assert GuardrailPolicy.from_json(policy.to_json()).to_dict() == policy.to_dict()
        json.dumps(policy.to_dict())  # must be JSON-serialisable

    def test_from_json_accepts_path_and_path_string(self, tmp_path: Path) -> None:
        policy = build_policy()
        file = tmp_path / "policy.cfg"  # deliberately not *.json
        file.write_text(policy.to_json(), encoding="utf-8")
        assert GuardrailPolicy.from_json(file).to_dict() == policy.to_dict()
        assert GuardrailPolicy.from_json(str(file)).to_dict() == policy.to_dict()
        assert GuardrailPolicy.from_file(file).to_dict() == policy.to_dict()

    def test_from_json_reports_bad_json(self) -> None:
        with pytest.raises(json.JSONDecodeError):
            GuardrailPolicy.from_json("{not json")
        with pytest.raises(json.JSONDecodeError):
            GuardrailPolicy.from_json("definitely/not/a/file")

    def test_from_file_missing(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            GuardrailPolicy.from_file(tmp_path / "nope.json")

    def test_engine_constructors(self, tmp_path: Path) -> None:
        policy = build_policy()
        file = tmp_path / "p.json"
        file.write_text(policy.to_json(), encoding="utf-8")
        for engine in (
            QueryRail.from_dict(policy.to_dict()),
            QueryRail.from_json(policy.to_json()),
            QueryRail.from_file(file),
        ):
            assert engine.validate("SELECT id FROM orders WHERE tenant_id = 1", {"tenant_id": 1}).allowed


class TestResultModels:
    def test_result_helpers(self) -> None:
        rejected = GuardrailResult(
            allowed=False,
            action="reject",
            operation="SELECT",
            original_sql="x",
            sql=None,
            violations=[Violation(stage="table", code="UNAUTHORIZED_TABLE", message="no", details={"t": 1})],
            stages=[StageReport(stage="table", passed=False, duration_ms=1.23456, notes=["n"])],
        )
        assert rejected.codes == ["UNAUTHORIZED_TABLE"]
        assert rejected.summary() == "[REJECTED] table:UNAUTHORIZED_TABLE - no"
        data = rejected.to_dict()
        assert data["stages"][0]["duration_ms"] == 1.235
        assert json.loads(json.dumps(data)) == data

        allowed = GuardrailResult(
            allowed=True, action="rewrite", operation="SELECT", original_sql="a", sql="b"
        )
        assert allowed.summary() == "[REWRITE] SELECT: b"
