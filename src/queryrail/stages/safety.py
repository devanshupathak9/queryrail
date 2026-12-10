"""Stage 6: functions, joins, CTEs, subqueries, tautologies, LIMIT and complexity budgets."""

from __future__ import annotations

from typing import Any

from sqlglot import exp

from queryrail.ast_utils import (
    compute_subquery_depth,
    count_ast_nodes,
    count_where_predicates,
    extract_function_names,
    extract_literal_value,
    is_tautology,
)
from queryrail.models import GuardrailPolicy, SafetyPolicy, Violation


def _normalize_join_type(raw: str) -> str:
    """Canonicalise a join type: drop ``OUTER`` and map the empty string to ``INNER``."""
    parts = [p for p in raw.strip().upper().split() if p != "OUTER"]
    return " ".join(parts) if parts else "INNER"


def _join_type(join: exp.Join) -> str:
    """Canonical join type such as ``INNER``, ``LEFT``, ``CROSS``, ``NATURAL`` or ``LEFT SEMI``."""
    parts = [str(p) for p in (join.method, join.side, join.kind) if p]
    return _normalize_join_type(" ".join(parts))


def _limit_node(value: int) -> exp.Limit:
    return exp.Limit(expression=exp.Literal.number(value))


def _literal_row_count(limit_node: exp.Expression) -> int | None:
    """Row count of a ``LIMIT n`` / ``FETCH FIRST n ROWS`` clause, or None if not a plain positive int."""
    if isinstance(limit_node, exp.Limit):
        value = extract_literal_value(limit_node.expression)
    elif isinstance(limit_node, exp.Fetch):
        options = limit_node.args.get("limit_options")
        percent = limit_node.args.get("percent") or (options is not None and options.args.get("percent"))
        if percent:
            return None
        count = limit_node.args.get("count")
        value = 1 if count is None else extract_literal_value(count)
    else:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _enforce_row_limit(
    ast: exp.Select | exp.Union,
    safety: SafetyPolicy,
) -> tuple[bool, list[Violation]]:
    """Require / cap the row limit of a top-level query; returns ``(rewritten, violations)``."""
    max_limit = safety.max_limit
    limit_node = ast.args.get("limit")

    if limit_node is None:
        if safety.auto_limit and max_limit is not None:
            ast.set("limit", _limit_node(max_limit))
            return True, []
        if safety.require_limit:
            return False, [
                Violation(
                    stage="safety",
                    code="MISSING_LIMIT",
                    message="SELECT queries must include a LIMIT clause.",
                )
            ]
        return False, []

    row_count = _literal_row_count(limit_node)
    if row_count is None:
        return False, [
            Violation(
                stage="safety",
                code="INVALID_LIMIT",
                message="LIMIT must be a positive integer literal.",
            )
        ]
    if max_limit is not None and row_count > max_limit:
        if safety.auto_limit:
            ast.set("limit", _limit_node(max_limit))
            return True, []
        return False, [
            Violation(
                stage="safety",
                code="LIMIT_EXCEEDED",
                message=f"LIMIT {row_count} exceeds max_limit={max_limit}.",
                details={"limit": row_count, "max_limit": max_limit},
            )
        ]
    return False, []


def validate_stage_safety(
    ast: exp.Expression,
    operation: str,
    policy: GuardrailPolicy,
) -> tuple[dict[str, Any], bool, list[Violation], list[str]]:
    """Enforce function allow/block lists, joins, subqueries, CTEs, tautologies, and complexity limits."""
    violations: list[Violation] = []
    notes: list[str] = []
    safety = policy.safety
    rewritten = False

    # 1. Functions
    functions = extract_function_names(ast)
    for fn in functions:
        if fn in safety.blocked_functions:
            violations.append(
                Violation(
                    stage="safety",
                    code="BLOCKED_FUNCTION",
                    message=f"Dangerous SQL function '{fn}' is blocked.",
                    details={"function": fn},
                )
            )
        elif safety.allowed_functions is not None and fn not in safety.allowed_functions:
            violations.append(
                Violation(
                    stage="safety",
                    code="FUNCTION_NOT_ALLOWED",
                    message=(
                        f"Function '{fn}' is not in allowed_functions {sorted(safety.allowed_functions)}."
                    ),
                    details={"function": fn},
                )
            )

    # 2. Joins
    joins = list(ast.find_all(exp.Join))
    if joins:
        if not safety.allow_joins:
            violations.append(
                Violation(
                    stage="safety",
                    code="JOINS_FORBIDDEN",
                    message="JOIN operations are disabled by safety policy.",
                    details={"join_count": len(joins)},
                )
            )
        else:
            if len(joins) > safety.max_joins:
                violations.append(
                    Violation(
                        stage="safety",
                        code="TOO_MANY_JOINS",
                        message=f"Query uses {len(joins)} JOINs, exceeding max_joins={safety.max_joins}.",
                        details={"join_count": len(joins), "max_joins": safety.max_joins},
                    )
                )
            allowed_types = {_normalize_join_type(t) for t in safety.allowed_join_types}
            for join in joins:
                join_type = _join_type(join)
                if join_type not in allowed_types:
                    violations.append(
                        Violation(
                            stage="safety",
                            code="FORBIDDEN_JOIN_TYPE",
                            message=(
                                f"JOIN type '{join_type}' is not allowed. "
                                f"Allowed types: {sorted(allowed_types)}."
                            ),
                            details={"join_type": join_type},
                        )
                    )

    # 3. CTEs & Subqueries
    ctes = list(ast.find_all(exp.CTE))
    if ctes and not safety.allow_ctes:
        violations.append(
            Violation(
                stage="safety",
                code="CTES_FORBIDDEN",
                message="WITH Common Table Expressions (CTEs) are disabled by safety policy.",
            )
        )

    subquery_depth = compute_subquery_depth(ast)
    if subquery_depth > 0 and not safety.allow_subqueries:
        violations.append(
            Violation(
                stage="safety",
                code="SUBQUERIES_FORBIDDEN",
                message="Nested subqueries are disabled by safety policy.",
                details={"subquery_depth": subquery_depth},
            )
        )
    elif subquery_depth > safety.max_subquery_depth:
        violations.append(
            Violation(
                stage="safety",
                code="SUBQUERY_DEPTH_EXCEEDED",
                message=(
                    f"Subquery depth {subquery_depth} exceeds max_subquery_depth={safety.max_subquery_depth}."
                ),
                details={"subquery_depth": subquery_depth, "max": safety.max_subquery_depth},
            )
        )

    # 4. Tautology / injection pattern detection
    if safety.block_tautologies:
        for where in ast.find_all(exp.Where):
            if where.this is None:
                continue
            for node in where.this.walk():
                if is_tautology(node):
                    violations.append(
                        Violation(
                            stage="safety",
                            code="TAUTOLOGY_DETECTED",
                            message=f"Always-true tautology '{node.sql()}' detected in WHERE clause.",
                            details={"expression": node.sql()},
                        )
                    )
                    break

    # 5. Complexity budget
    ast_nodes = count_ast_nodes(ast)
    if ast_nodes > safety.max_ast_nodes:
        violations.append(
            Violation(
                stage="safety",
                code="AST_COMPLEXITY_EXCEEDED",
                message=f"AST size ({ast_nodes} nodes) exceeds max_ast_nodes={safety.max_ast_nodes}.",
                details={"ast_nodes": ast_nodes, "max_ast_nodes": safety.max_ast_nodes},
            )
        )

    where_predicates = count_where_predicates(ast)
    if where_predicates > safety.max_where_predicates:
        violations.append(
            Violation(
                stage="safety",
                code="TOO_MANY_PREDICATES",
                message=(
                    f"Query has {where_predicates} WHERE predicates, exceeding "
                    f"max_where_predicates={safety.max_where_predicates}."
                ),
                details={"where_predicates": where_predicates},
            )
        )

    # 6. LIMIT enforcement on SELECT / set operations
    if operation == "SELECT" and isinstance(ast, (exp.Select, exp.Union)):
        limit_rewritten, limit_violations = _enforce_row_limit(ast, safety)
        rewritten = rewritten or limit_rewritten
        violations.extend(limit_violations)

    metrics = {
        "functions": sorted(set(functions)),
        "join_count": len(joins),
        "cte_count": len(ctes),
        "subquery_depth": subquery_depth,
        "ast_nodes": ast_nodes,
        "where_predicates": where_predicates,
    }
    notes.append("Evaluated functions, joins, CTEs, subqueries, tautologies, and complexity limits.")
    return metrics, rewritten, violations, notes
