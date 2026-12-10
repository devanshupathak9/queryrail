"""Unit tests for the sqlglot helper functions."""

from __future__ import annotations

import pytest
import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from queryrail import DEFAULT_BLOCKED_FUNCTIONS
from queryrail.ast_utils import (
    NON_LITERAL,
    compute_subquery_depth,
    count_ast_nodes,
    count_where_predicates,
    extract_all_physical_tables,
    extract_cte_names,
    extract_function_names,
    extract_literal_value,
    extract_scope_table_bindings,
    has_sql_comments,
    is_same_scalar,
    is_tautology,
    make_literal_node,
    split_conjuncts,
    unwrap_parens,
)


def parse(sql: str, dialect: str = "postgres") -> exp.Expression:
    return sqlglot.parse_one(sql, read=dialect)


def expr(sql: str) -> exp.Expression:
    """Parse ``SELECT <expr>`` and return the projected expression."""
    return parse(f"SELECT {sql}").expressions[0]


def where(sql: str) -> exp.Expression:
    node = parse(f"SELECT 1 FROM t WHERE {sql}").args["where"].this
    assert node is not None
    return node


class TestLiterals:
    @pytest.mark.parametrize(
        ("sql", "expected"),
        [
            ("'abc'", "abc"),
            ("''", ""),
            ("42", 42),
            ("-7", -7),
            ("1.5", 1.5),
            ("1e3", 1000.0),
            ("TRUE", True),
            ("FALSE", False),
            ("NULL", None),
            ("(5)", 5),
            ("'x'::text", "x"),
            ("CAST('x' AS VARCHAR(10))", "x"),
            ("5::int", 5),
            ("1.5::numeric", 1.5),
            ("NULL::text", None),
        ],
    )
    def test_literals(self, sql: str, expected: object) -> None:
        value = extract_literal_value(expr(sql))
        assert value == expected
        assert type(value) is type(expected)

    @pytest.mark.parametrize(
        "sql",
        [
            "col",
            "1 + 1",
            "UPPER('x')",
            "'a' || 'b'",
            "'5'::int",
            "5.5::int",
            "TRUE::int",
            "(SELECT 1)",
            "-col",
            "$1",
        ],
    )
    def test_non_literals(self, sql: str) -> None:
        assert extract_literal_value(expr(sql)) is NON_LITERAL

    def test_none_node(self) -> None:
        assert extract_literal_value(None) is NON_LITERAL

    @pytest.mark.parametrize("value", [None, True, False, 0, 7, -7, 1.5, -1.5, "text", "it's"])
    def test_make_literal_node_roundtrip(self, value: object) -> None:
        node = make_literal_node(value)
        assert extract_literal_value(parse(f"SELECT {node.sql()}").expressions[0]) == value

    def test_is_same_scalar(self) -> None:
        assert is_same_scalar(1, 1)
        assert is_same_scalar(1, 1.0)
        assert is_same_scalar("a", "a")
        assert not is_same_scalar("1", 1)
        assert not is_same_scalar(True, 1)
        assert not is_same_scalar(1, True)
        assert is_same_scalar(True, True)
        assert not is_same_scalar(NON_LITERAL, NON_LITERAL)
        assert not is_same_scalar(1, NON_LITERAL)

    def test_non_literal_repr(self) -> None:
        assert repr(NON_LITERAL) == "NON_LITERAL"


class TestPredicates:
    def test_unwrap_parens(self) -> None:
        assert isinstance(unwrap_parens(where("((a = 1))")), exp.EQ)

    def test_split_conjuncts_flattens_and_unwraps(self) -> None:
        parts = split_conjuncts(where("a = 1 AND (b = 2 AND c = 3) AND d = 4"))
        assert [p.sql() for p in parts] == ["a = 1", "b = 2", "c = 3", "d = 4"]

    def test_split_conjuncts_keeps_or_intact(self) -> None:
        parts = split_conjuncts(where("a = 1 AND (b = 2 OR c = 3)"))
        assert [type(p) for p in parts] == [exp.EQ, exp.Or]

    @pytest.mark.parametrize(
        "sql",
        ["1 = 1", "'a' = 'a'", "TRUE", "NOT FALSE", "(1 = 1)", "a = a", "1 <> 2", "'x' != 'y'", "1.0 = 1"],
    )
    def test_tautologies(self, sql: str) -> None:
        assert is_tautology(where(sql))

    @pytest.mark.parametrize(
        "sql", ["a = 1", "1 = 2", "FALSE", "NOT TRUE", "a = b", "1 <> 1", "1 = '1'", "a > 1"]
    )
    def test_not_tautologies(self, sql: str) -> None:
        assert not is_tautology(where(sql))

    def test_count_where_predicates(self) -> None:
        node = parse(
            "SELECT 1 FROM t WHERE a = 1 AND b > 2 AND c IN (1, 2) AND d IS NULL AND e BETWEEN 1 AND 2 AND f LIKE 'x'"
        )
        assert count_where_predicates(node) == 6
        assert count_where_predicates(parse("SELECT 1 FROM t")) == 0


class TestStructure:
    @pytest.mark.parametrize(
        ("sql", "depth"),
        [
            ("SELECT a FROM t", 0),
            ("SELECT a FROM t UNION SELECT b FROM u", 0),
            ("WITH c AS (SELECT 1 FROM t) SELECT * FROM c", 0),
            ("INSERT INTO t (a) SELECT b FROM u", 0),
            ("SELECT a FROM t WHERE a IN (SELECT b FROM u)", 1),
            ("SELECT a FROM t WHERE a IN (SELECT b FROM u UNION SELECT c FROM v)", 1),
            ("SELECT * FROM (SELECT * FROM (SELECT 1) a) b", 2),
            ("WITH c AS (SELECT a FROM t WHERE a IN (SELECT b FROM u)) SELECT a FROM c", 1),
            ("SELECT a, (SELECT max(b) FROM u) FROM t", 1),
        ],
    )
    def test_subquery_depth(self, sql: str, depth: int) -> None:
        assert compute_subquery_depth(parse(sql)) == depth

    def test_cte_names_and_tables(self) -> None:
        node = parse(
            "WITH c AS (SELECT a FROM t), d AS (SELECT b FROM u) SELECT a FROM c JOIN d ON 1 = 1 JOIN t ON 1 = 1"
        )
        names = extract_cte_names(node)
        assert names == {"c", "d"}
        assert extract_all_physical_tables(node, names) == ["t", "u"]

    def test_scope_table_bindings_ignore_nested_scopes(self) -> None:
        node = parse("SELECT 1 FROM orders o JOIN customers ON 1 = 1 WHERE o.id IN (SELECT id FROM secret)")
        aliases, tables = extract_scope_table_bindings(node, set())
        assert tables == ["orders", "customers"]
        assert aliases == {"orders": "orders", "o": "orders", "customers": "customers"}

    def test_node_count_grows_with_query(self) -> None:
        assert count_ast_nodes(parse("SELECT a FROM t")) < count_ast_nodes(
            parse("SELECT a, b, c FROM t WHERE a = 1")
        )


class TestFunctions:
    def test_names_are_upper_cased_and_include_builtins_and_anonymous(self) -> None:
        names = extract_function_names(parse("SELECT count(*), upper(a), my_udf(b) FROM t"))
        assert {"COUNT", "UPPER", "MY_UDF"} <= set(names)

    def test_generate_series_alias(self) -> None:
        assert "GENERATE_SERIES" in extract_function_names(parse("SELECT * FROM generate_series(1, 3)"))

    @pytest.mark.parametrize(
        "dialect",
        ["postgres", "mysql", "sqlite", "tsql", "oracle", "bigquery", "snowflake", "duckdb", "redshift"],
    )
    def test_every_default_blocked_function_is_detected_in_every_dialect(self, dialect: str) -> None:
        """Guards against sqlglot renaming nodes so that the blocklist silently stops matching."""
        undetected = []
        for name in sorted(DEFAULT_BLOCKED_FUNCTIONS):
            try:
                node = sqlglot.parse_one(f"SELECT {name}(1, 2) FROM t", read=dialect)
            except ParseError:
                continue  # unparseable queries are rejected by the parser stage anyway
            if name not in extract_function_names(node):
                undetected.append(name)
        assert not undetected, f"{dialect}: blocklisted functions not detected: {undetected}"


class TestComments:
    @pytest.mark.parametrize(
        ("dialect", "sql"),
        [
            ("postgres", "SELECT id FROM t -- hi"),
            ("postgres", "SELECT id /* hi */ FROM t"),
            ("mysql", "SELECT id FROM t # hi"),
            ("mysql", "SELECT /*! 1 */ id FROM t"),
        ],
    )
    def test_detects_comments(self, dialect: str, sql: str) -> None:
        assert has_sql_comments(parse(sql, dialect), sql, dialect)

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT comment FROM t",
            "SELECT id FROM t WHERE x = '-- no'",
            "SELECT id FROM t WHERE x = '/* no */'",
        ],
    )
    def test_no_false_positives(self, sql: str) -> None:
        assert not has_sql_comments(parse(sql), sql, "postgres")
