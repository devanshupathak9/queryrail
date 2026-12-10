"""AST inspection and rewriting helpers built on sqlglot."""

from __future__ import annotations

from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError


class _NonLiteralSentinel:
    """Sentinel representing a non-literal SQL expression."""

    def __repr__(self) -> str:
        return "NON_LITERAL"


NON_LITERAL = _NonLiteralSentinel()


def unwrap_parens(node: exp.Expression) -> exp.Expression:
    """Strip outer parentheses around an expression."""
    current = node
    while isinstance(current, exp.Paren):
        if current.this is None:
            break
        current = current.this
    return current


def split_conjuncts(node: exp.Expression) -> list[exp.Expression]:
    """Flatten top-level AND expressions into a list of conjuncts."""
    expr = unwrap_parens(node)
    if isinstance(expr, exp.And):
        return split_conjuncts(expr.this) + split_conjuncts(expr.expression)
    return [expr]


def extract_cte_names(ast: exp.Expression) -> set[str]:
    """Collect all CTE alias names defined in WITH clauses."""
    names: set[str] = set()
    for cte in ast.find_all(exp.CTE):
        alias = cte.alias_or_name
        if alias:
            names.add(alias.lower())
    return names


def extract_scope_table_bindings(
    scope_node: exp.Expression,
    cte_names: set[str],
) -> tuple[dict[str, str], list[str]]:
    """
    Extract table bindings directly belonging to a single SELECT or UPDATE scope
    (excluding nested subqueries).

    Returns:
        (alias_to_table, ordered_physical_tables)
        where alias_to_table maps both lowercase alias (if present) and lowercase
        table name to the lowercase physical table name (or CTE name if virtual).
    """
    alias_map: dict[str, str] = {}
    physical_tables: list[str] = []

    def _visit_direct(node: exp.Expression) -> None:
        if node is not scope_node and isinstance(node, (exp.Select, exp.Subquery, exp.CTE, exp.Union)):
            return
        if isinstance(node, exp.Table):
            table_name = node.name.lower()
            if not table_name:
                return
            alias = node.alias.lower() if node.alias else ""
            if table_name not in cte_names:
                physical_tables.append(table_name)
            alias_map[table_name] = table_name
            if alias:
                alias_map[alias] = table_name
            return
        for child in node.iter_expressions():
            _visit_direct(child)

    _visit_direct(scope_node)
    return alias_map, physical_tables


def extract_all_physical_tables(ast: exp.Expression, cte_names: set[str]) -> list[str]:
    """Return deduplicated ordered physical table names across the full AST."""
    seen: set[str] = set()
    ordered: list[str] = []
    for table in ast.find_all(exp.Table):
        name = table.name.lower()
        if not name or name in cte_names:
            continue
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def extract_literal_value(node: exp.Expression | None) -> Any:
    """
    Convert a literal AST node to a Python scalar value.
    Returns NON_LITERAL if the expression is not a static literal.
    """
    if node is None:
        return NON_LITERAL
    expr = unwrap_parens(node)
    if isinstance(expr, exp.Null):
        return None
    if isinstance(expr, exp.Boolean):
        return bool(expr.this)
    if isinstance(expr, exp.Literal):
        if expr.is_string:
            return expr.this
        raw = expr.this
        try:
            return int(raw)
        except ValueError:
            pass
        try:
            return float(raw)
        except ValueError:
            return NON_LITERAL
    if isinstance(expr, exp.Neg):
        val = extract_literal_value(expr.this)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return -val
        return NON_LITERAL
    if isinstance(expr, (exp.Cast, exp.TryCast)):
        return _extract_cast_literal(expr)
    return NON_LITERAL


def _extract_cast_literal(expr: exp.Cast | exp.TryCast) -> Any:
    """Unwrap ``'x'::text`` / ``CAST(5 AS int)``; only value-preserving casts count as literals."""
    inner = extract_literal_value(expr.this)
    if inner is NON_LITERAL or inner is None:
        return inner
    target = expr.to
    if isinstance(inner, str) and target.is_type(*exp.DataType.TEXT_TYPES):
        return inner
    if isinstance(inner, bool):
        return NON_LITERAL
    if isinstance(inner, int) and target.is_type(*exp.DataType.NUMERIC_TYPES):
        return inner
    if isinstance(inner, float) and target.is_type(
        *(exp.DataType.NUMERIC_TYPES - exp.DataType.INTEGER_TYPES)
    ):
        return inner
    return NON_LITERAL


def make_literal_node(value: Any) -> exp.Expression:
    """Build a sqlglot AST expression representing a Python scalar value."""
    if value is None:
        return exp.Null()
    if isinstance(value, bool):
        return exp.Boolean(this=value)
    if isinstance(value, (int, float)):
        if value < 0:
            return exp.Neg(this=exp.Literal.number(abs(value)))
        return exp.Literal.number(value)
    return exp.Literal.string(str(value))


def is_same_scalar(left: Any, right: Any) -> bool:
    """Compare two literal values; ``True`` never equals ``1`` and non-literals never match."""
    if left is NON_LITERAL or right is NON_LITERAL:
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    return bool(left == right)


def is_tautology(node: exp.Expression) -> bool:
    """Detect classic always-true predicates like 1=1, 'a'='a', TRUE, NOT FALSE."""
    expr = unwrap_parens(node)
    if isinstance(expr, exp.Boolean) and expr.this is True:
        return True
    if isinstance(expr, exp.Not):
        inner = unwrap_parens(expr.this)
        if isinstance(inner, exp.Boolean) and inner.this is False:
            return True
    if isinstance(expr, exp.EQ):
        left = unwrap_parens(expr.this)
        right = unwrap_parens(expr.expression)
        left_lit = extract_literal_value(left)
        right_lit = extract_literal_value(right)
        if left_lit is not NON_LITERAL and right_lit is not NON_LITERAL:
            return is_same_scalar(left_lit, right_lit)
        if isinstance(left, exp.Column) and isinstance(right, exp.Column):
            return left.sql().lower() == right.sql().lower()
    if isinstance(expr, exp.NEQ):
        left_lit = extract_literal_value(expr.this)
        right_lit = extract_literal_value(expr.expression)
        if left_lit is not NON_LITERAL and right_lit is not NON_LITERAL:
            return not is_same_scalar(left_lit, right_lit)
    return False


def has_sql_comments(ast: exp.Expression, raw_sql: str, dialect: str) -> bool:
    """Detect SQL comments in the AST or the token stream.

    sqlglot attaches every comment (``--``, ``/* */``, ``#``) to a neighbouring token and
    never emits comment tokens, so only ``Token.comments`` is inspected. (The ``COMMENT``
    *token type* is the SQL keyword, e.g. a column named ``comment``, not a comment.)
    """
    for node in ast.walk():
        if getattr(node, "comments", None):
            return True
    try:
        tokens = sqlglot.tokenize(raw_sql, read=dialect)
    except SqlglotError:
        return False
    return any(tok.comments for tok in tokens)


def compute_subquery_depth(ast: exp.Expression) -> int:
    """
    Compute the maximum nesting depth of subqueries beneath the statement's own query body.

    The statement's own ``SELECT`` (or each branch of a top-level ``UNION``), the
    ``SELECT`` feeding an ``INSERT ... SELECT``, and the body of every CTE are
    "query roots" and do not count as nested; only ``SELECT`` nodes below them do.
    That way ``allow_ctes=True, allow_subqueries=False`` and ``allow_unions=True``
    behave intuitively.
    """

    def _depth(node: exp.Expression, is_query_root: bool) -> int:
        if isinstance(node, exp.CTE):
            return _depth(node.this, True) if node.this is not None else 0
        if isinstance(node, exp.Insert) and node.expression is not None:
            body = node.expression
            rest = [c for c in node.iter_expressions() if c is not body]
            return max([_depth(body, True)] + [_depth(c, False) for c in rest])
        own = 1 if isinstance(node, exp.Select) and not is_query_root else 0
        children_are_roots = is_query_root and isinstance(node, exp.Union)
        return own + max((_depth(c, children_are_roots) for c in node.iter_expressions()), default=0)

    return _depth(ast, True)


def count_ast_nodes(ast: exp.Expression) -> int:
    """Count total AST nodes for complexity budgeting."""
    return sum(1 for _ in ast.walk())


def count_where_predicates(ast: exp.Expression) -> int:
    """Count atomic boolean predicates across all WHERE clauses."""
    total = 0
    for where in ast.find_all(exp.Where):
        if where.this is None:
            continue
        for node in where.this.walk():
            if isinstance(
                node,
                (
                    exp.EQ,
                    exp.NEQ,
                    exp.GT,
                    exp.GTE,
                    exp.LT,
                    exp.LTE,
                    exp.Like,
                    exp.ILike,
                    exp.In,
                    exp.Is,
                    exp.Between,
                ),
            ):
                total += 1
    return total


#: sqlglot parses a few functions into internal nodes whose canonical name is not the
#: one the user wrote (e.g. Postgres ``generate_series`` becomes ``EXPLODING_GENERATE_SERIES``).
#: Map them back so blocklists / allowlists match what appears in the SQL text.
_FUNCTION_NAME_ALIASES: dict[str, str] = {
    "EXPLODING_GENERATE_SERIES": "GENERATE_SERIES",
}


def extract_function_names(ast: exp.Expression) -> list[str]:
    """Extract normalized (upper-case) names of every function called anywhere in the AST."""
    funcs: list[str] = []
    for node in ast.walk():
        if isinstance(node, exp.Anonymous):
            name = node.name.upper()
        elif isinstance(node, exp.Func):
            name = (node.sql_name() or "").upper()
        else:
            continue
        if name:
            funcs.append(_FUNCTION_NAME_ALIASES.get(name, name))
    return funcs
