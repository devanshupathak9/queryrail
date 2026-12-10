"""The :class:`QueryRail` engine: runs the six-stage validation pipeline."""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from queryrail.models import GuardrailPolicy, GuardrailResult, StageReport, Violation
from queryrail.stages import (
    validate_stage_columns,
    validate_stage_parse,
    validate_stage_safety,
    validate_stage_scope,
    validate_stage_statement,
    validate_stage_tables,
)

logger = logging.getLogger(__name__)


class QueryRail:
    """AST-based guardrail for LLM-generated SQL.

    Every query goes through six stages:

    1. **Parser**: one statement, valid syntax, no comments.
    2. **Statement**: ``SELECT``, or a permitted ``INSERT`` / ``UPDATE`` (``UPDATE`` needs a ``WHERE``).
    3. **Table**: table allowlist and per-table operation matrix.
    4. **Column**: no ``SELECT *``; read / insert / update allowlists; value rules.
    5. **Scope**: mandatory server-provided tenant / ID filter (checked, or injected in ``enforce`` mode).
    6. **Safety**: functions, joins, CTEs, subqueries, tautologies, ``LIMIT`` and complexity budgets.

    The engine fails closed: a query that cannot be parsed, or that triggers an
    unexpected internal error, is rejected rather than raising.

    Example:
        >>> guard = QueryRail(policy)                                   # doctest: +SKIP
        >>> result = guard.validate(sql, scope={"tenant_id": "org_42"}) # doctest: +SKIP
        >>> if result.allowed:                                          # doctest: +SKIP
        ...     cursor.execute(result.sql)
    """

    def __init__(self, policy: GuardrailPolicy) -> None:
        self.policy = policy

    @classmethod
    def from_dict(cls, config: dict[str, Any]) -> QueryRail:
        """Build an engine from a policy dictionary (see :meth:`GuardrailPolicy.from_dict`)."""
        return cls(GuardrailPolicy.from_dict(config))

    @classmethod
    def from_json(cls, source: str | Path) -> QueryRail:
        """Build an engine from JSON text, or from a JSON file when given a path."""
        return cls(GuardrailPolicy.from_json(source))

    @classmethod
    def from_file(cls, path: str | Path) -> QueryRail:
        """Build an engine from a JSON policy file."""
        return cls(GuardrailPolicy.from_file(path))

    def validate(
        self,
        sql: str,
        scope: Mapping[str, Any] | None = None,
    ) -> GuardrailResult:
        """Validate (and, depending on policy, scope-enforce / limit-cap) a SQL statement.

        Args:
            sql: Raw SQL produced by a model or user.
            scope: Server-provided runtime scope, e.g. ``{"tenant_id": "org_1"}``. Never
                derive this from model output.

        Returns:
            A :class:`GuardrailResult`. When ``allowed`` is true, execute ``result.sql``
            (the normalised, possibly rewritten statement), not the original text.
        """
        try:
            return self._run_pipeline(sql, dict(scope) if scope else None)
        except RecursionError:
            return self._failure(sql, "QUERY_TOO_COMPLEX", "Query is nested too deeply to validate safely.")
        except Exception as exc:  # fail closed: an internal error must never look like approval
            logger.exception("QueryRail internal error while validating SQL")
            return self._failure(
                sql,
                "INTERNAL_ERROR",
                f"Validation failed unexpectedly ({type(exc).__name__}); the query was rejected.",
            )

    def _failure(self, sql: Any, code: str, message: str) -> GuardrailResult:
        return GuardrailResult(
            allowed=False,
            action="reject",
            operation=None,
            original_sql=sql if isinstance(sql, str) else repr(sql),
            sql=None,
            violations=[Violation(stage="engine", code=code, message=message)],
            metadata={"dialect": self.policy.dialect},
        )

    def _run_pipeline(self, sql: str, scope: dict[str, Any] | None) -> GuardrailResult:
        policy = self.policy
        violations: list[Violation] = []
        stages: list[StageReport] = []
        metadata: dict[str, Any] = {"dialect": policy.dialect}
        operation: str | None = None

        def record(stage: str, started: float, found: list[Violation], notes: list[str]) -> None:
            stages.append(
                StageReport(
                    stage=stage,
                    passed=not found,
                    duration_ms=(time.perf_counter() - started) * 1000,
                    notes=notes,
                )
            )
            violations.extend(found)

        def reject() -> GuardrailResult:
            return GuardrailResult(
                allowed=False,
                action="reject",
                operation=operation,
                original_sql=sql if isinstance(sql, str) else repr(sql),
                sql=None,
                violations=violations,
                stages=stages,
                metadata=metadata,
            )

        def must_stop() -> bool:
            return policy.fail_fast and bool(violations)

        # Stage 1: parser
        started = time.perf_counter()
        ast, found, notes = validate_stage_parse(sql, policy)
        record("parser", started, found, notes)
        if ast is None or must_stop():
            return reject()

        # Stage 2: statement
        started = time.perf_counter()
        operation, found, notes = validate_stage_statement(ast, policy)
        record("statement", started, found, notes)
        if operation is None or must_stop():
            return reject()

        # Stage 3: tables
        started = time.perf_counter()
        table_meta, found, notes = validate_stage_tables(ast, operation, policy)
        metadata.update(table_meta)
        record("table", started, found, notes)
        if must_stop():
            return reject()

        # Stage 4: columns and write constraints
        started = time.perf_counter()
        found, notes = validate_stage_columns(ast, operation, policy)
        record("column", started, found, notes)
        if must_stop():
            return reject()

        # Stage 5: ID / scope (may rewrite the AST in "enforce" mode)
        started = time.perf_counter()
        scope_rewritten, found, notes = validate_stage_scope(ast, operation, policy, scope)
        record("scope", started, found, notes)
        if must_stop():
            return reject()

        # Stage 6: safety and complexity (may cap / inject LIMIT)
        started = time.perf_counter()
        safety_meta, safety_rewritten, found, notes = validate_stage_safety(ast, operation, policy)
        rewritten = scope_rewritten or safety_rewritten
        metadata.update(safety_meta)
        metadata["rewritten"] = rewritten
        record("safety", started, found, notes)

        if violations:
            return reject()

        return GuardrailResult(
            allowed=True,
            action="rewrite" if rewritten else "allow",
            operation=operation,
            original_sql=sql,
            sql=ast.sql(dialect=policy.dialect),
            violations=[],
            stages=stages,
            metadata=metadata,
        )


#: Backwards-compatible alias for the engine's former name.
SQLGuardrail = QueryRail
