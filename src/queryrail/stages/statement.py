"""Stage 2: allow only permitted top-level statement types and block unsafe modifiers."""

from __future__ import annotations

from sqlglot import exp

from queryrail.models import GuardrailPolicy, Violation

#: Statement node types that must never appear *below* the root statement.
#: ``WITH d AS (DELETE ... RETURNING *) SELECT ...`` would otherwise smuggle a
#: ``DELETE`` past every per-operation check. Resolved by name so that the module
#: works across sqlglot releases that rename or add node types.
_NESTED_FORBIDDEN_NAMES = (
    "Insert", "Update", "Delete", "Merge", "Create", "Drop", "Alter", "AlterTable",
    "TruncateTable", "Command", "Copy", "Grant", "Revoke", "Set", "Use", "Transaction",
    "Commit", "Rollback", "Execute", "Pragma", "Analyze", "Kill", "LoadData",
)  # fmt: skip
_NESTED_FORBIDDEN: tuple[type[exp.Expression], ...] = tuple(
    getattr(exp, name) for name in _NESTED_FORBIDDEN_NAMES if hasattr(exp, name)
)


def validate_stage_statement(
    ast: exp.Expression,
    policy: GuardrailPolicy,
) -> tuple[str | None, list[Violation], list[str]]:
    """Validate top-level statement type and prohibit unsafe statement modifiers."""
    violations: list[Violation] = []
    notes: list[str] = []

    operation: str | None = None
    if isinstance(ast, exp.Select):
        operation = "SELECT"
    elif isinstance(ast, exp.Union):
        operation = "SELECT"
        if not policy.safety.allow_unions:
            violations.append(
                Violation(
                    stage="statement",
                    code="UNION_FORBIDDEN",
                    message="UNION / INTERSECT / EXCEPT set operations are disabled by policy.",
                )
            )
    elif isinstance(ast, exp.Insert):
        operation = "INSERT"
    elif isinstance(ast, exp.Update):
        operation = "UPDATE"
    else:
        violations.append(
            Violation(
                stage="statement",
                code="FORBIDDEN_STATEMENT",
                message=(
                    f"Statement type '{type(ast).__name__}' is not allowed. "
                    "Only policy-permitted SELECT, INSERT, and UPDATE statements are supported."
                ),
                details={"ast_type": type(ast).__name__},
            )
        )
        return None, violations, notes

    # Block data-modifying / DDL statements nested below the root (e.g. inside a CTE)
    for node in ast.walk():
        if node is not ast and isinstance(node, _NESTED_FORBIDDEN):
            violations.append(
                Violation(
                    stage="statement",
                    code="NESTED_STATEMENT_FORBIDDEN",
                    message=(
                        f"Nested {type(node).__name__} statements (e.g. data-modifying CTEs) are not allowed."
                    ),
                    details={"statement": type(node).__name__},
                )
            )
            break

    # Block UNION anywhere in nested queries/CTEs when disallowed
    if operation == "SELECT" and not isinstance(ast, exp.Union) and not policy.safety.allow_unions:
        if ast.find(exp.Union) is not None:
            violations.append(
                Violation(
                    stage="statement",
                    code="UNION_FORBIDDEN",
                    message="UNION / INTERSECT / EXCEPT set operations are disabled by policy.",
                )
            )

    # Block SELECT ... INTO (creates tables)
    for select_node in ast.find_all(exp.Select):
        if select_node.args.get("into") is not None:
            violations.append(
                Violation(
                    stage="statement",
                    code="SELECT_INTO_FORBIDDEN",
                    message="SELECT ... INTO table creation is forbidden.",
                )
            )
            break

    # Block FOR UPDATE / locking clauses
    if not policy.safety.allow_locking_clauses and ast.find(exp.Lock) is not None:
        violations.append(
            Violation(
                stage="statement",
                code="LOCKING_CLAUSE_FORBIDDEN",
                message="Row locking clauses (FOR UPDATE / FOR SHARE) are forbidden.",
            )
        )

    if operation == "INSERT":
        if isinstance(ast.expression, (exp.Select, exp.Union)) and not policy.safety.allow_insert_select:
            violations.append(
                Violation(
                    stage="statement",
                    code="INSERT_SELECT_FORBIDDEN",
                    message="INSERT ... SELECT is disabled; provide explicit VALUES rows.",
                )
            )
        if ast.args.get("conflict") is not None and not policy.safety.allow_upsert:
            violations.append(
                Violation(
                    stage="statement",
                    code="UPSERT_FORBIDDEN",
                    message="ON CONFLICT / ON DUPLICATE KEY upsert clauses are disabled by policy.",
                )
            )

    if operation == "UPDATE":
        if ast.args.get("where") is None:
            violations.append(
                Violation(
                    stage="statement",
                    code="MISSING_WHERE",
                    message="UPDATE statements without a WHERE clause are unconditionally rejected.",
                )
            )
        has_from = ast.args.get("from_") is not None or ast.args.get("from") is not None
        if (has_from or ast.args.get("joins")) and not policy.safety.allow_joins:
            violations.append(
                Violation(
                    stage="statement",
                    code="UPDATE_JOIN_FORBIDDEN",
                    message="Multi-table UPDATE ... FROM / JOIN is disabled when allow_joins=False.",
                )
            )

    notes.append(f"Classified statement operation as {operation}.")
    return operation, violations, notes
