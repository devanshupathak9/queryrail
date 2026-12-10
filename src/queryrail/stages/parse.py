"""Stage 1: parse raw SQL into a single AST and enforce comment / stacked-statement rules."""

from __future__ import annotations

from typing import Any, cast

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from queryrail.ast_utils import has_sql_comments
from queryrail.models import GuardrailPolicy, Violation

STAGE = "parser"


def validate_stage_parse(
    raw_sql: Any,
    policy: GuardrailPolicy,
) -> tuple[exp.Expression | None, list[Violation], list[str]]:
    """Parse raw SQL into a single AST and enforce comment / multi-statement rules.

    Never raises for bad input: tokenizer errors, parser errors and pathological
    nesting all come back as violations with ``ast=None``.
    """
    violations: list[Violation] = []
    notes: list[str] = []

    if not isinstance(raw_sql, str):
        violations.append(
            Violation(
                stage=STAGE,
                code="INVALID_SQL_TYPE",
                message=f"SQL must be a string, got {type(raw_sql).__name__}.",
            )
        )
        return None, violations, notes

    if not raw_sql.strip():
        violations.append(Violation(stage=STAGE, code="EMPTY_SQL", message="SQL query is empty."))
        return None, violations, notes

    max_length = policy.safety.max_sql_length
    if max_length is not None and len(raw_sql) > max_length:
        violations.append(
            Violation(
                stage=STAGE,
                code="SQL_TOO_LONG",
                message=f"SQL is {len(raw_sql)} characters long, exceeding max_sql_length={max_length}.",
                details={"length": len(raw_sql), "max_sql_length": max_length},
            )
        )
        return None, violations, notes

    try:
        parsed = sqlglot.parse(raw_sql, read=policy.dialect)
    except SqlglotError as exc:  # ParseError, TokenError, UnsupportedError, ...
        violations.append(
            Violation(
                stage=STAGE,
                code="PARSE_ERROR",
                message=f"Failed to parse SQL query: {exc}",
            )
        )
        return None, violations, notes
    except RecursionError:
        violations.append(
            Violation(
                stage=STAGE,
                code="PARSE_ERROR",
                message="SQL is nested too deeply to parse safely.",
            )
        )
        return None, violations, notes

    expressions = [node for node in parsed if node is not None]
    if not expressions:
        violations.append(
            Violation(
                stage=STAGE,
                code="PARSE_ERROR",
                message="Query did not produce a valid SQL AST.",
            )
        )
        return None, violations, notes

    if len(expressions) > 1:
        violations.append(
            Violation(
                stage=STAGE,
                code="MULTI_STATEMENT",
                message=(f"Expected 1 SQL statement, got {len(expressions)} (stacked queries are blocked)."),
                details={"statement_count": len(expressions)},
            )
        )
        return None, violations, notes

    ast = cast(exp.Expression, expressions[0])
    if not policy.safety.allow_comments and has_sql_comments(ast, raw_sql, policy.dialect):
        violations.append(
            Violation(
                stage=STAGE,
                code="COMMENTS_FORBIDDEN",
                message="SQL comments (-- or /* ... */) are not allowed.",
            )
        )

    notes.append(f"Parsed {type(ast).__name__} AST using dialect '{policy.dialect}'.")
    return ast, violations, notes
