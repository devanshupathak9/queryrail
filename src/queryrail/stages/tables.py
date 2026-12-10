"""Stage 3: table allowlist and per-table operation matrix."""

from __future__ import annotations

from typing import Any

from sqlglot import exp

from queryrail.ast_utils import (
    extract_all_physical_tables,
    extract_cte_names,
    extract_scope_table_bindings,
)
from queryrail.models import GuardrailPolicy, Violation
from queryrail.stages._common import get_insert_target_table, get_update_target_table


def validate_stage_tables(
    ast: exp.Expression,
    operation: str,
    policy: GuardrailPolicy,
) -> tuple[dict[str, Any], list[Violation], list[str]]:
    """Verify every referenced physical table is allowlisted and permits the requested operation."""
    violations: list[Violation] = []
    notes: list[str] = []

    cte_names = extract_cte_names(ast)
    physical_tables = extract_all_physical_tables(ast, cte_names)

    # Policies are keyed by bare table name, so a schema/catalog qualifier must not be
    # able to redirect an allowlisted name to a different (unvetted) relation.
    flagged: set[str] = set()
    for table in ast.find_all(exp.Table):
        table_name = table.name.lower()
        if not table_name:
            continue  # table-valued function etc.; function checks happen in the safety stage
        catalog = table.catalog.lower()
        schema = table.db.lower()
        if not (catalog or (schema and schema not in policy.allowed_schemas)):
            continue
        qualified = ".".join(part for part in (catalog, schema, table_name) if part)
        if qualified in flagged:
            continue
        flagged.add(qualified)
        violations.append(
            Violation(
                stage="table",
                code="UNAUTHORIZED_SCHEMA",
                message=(
                    f"Table '{qualified}' uses a catalog/schema qualifier that is not allowed "
                    f"(allowed_schemas={sorted(policy.allowed_schemas)}); "
                    "reference the table by its bare name."
                ),
                details={"table": table_name, "schema": schema or None, "catalog": catalog or None},
            )
        )

    target_table: str | None = None
    if operation == "INSERT" and isinstance(ast, exp.Insert):
        target_table = get_insert_target_table(ast)
    elif operation == "UPDATE" and isinstance(ast, exp.Update):
        target_table = get_update_target_table(ast)

    if not physical_tables and target_table is None:
        violations.append(
            Violation(
                stage="table",
                code="NO_TABLE_REFERENCED",
                message="Query must reference at least one allowlisted table.",
            )
        )
        return {"tables": [], "cte_names": sorted(cte_names)}, violations, notes

    # Check target write table first
    if target_table is not None:
        tbl_policy = policy.tables.get(target_table)
        if tbl_policy is None:
            violations.append(
                Violation(
                    stage="table",
                    code="UNAUTHORIZED_TABLE",
                    message=f"Target table '{target_table}' is not in the allowlist.",
                    details={"table": target_table, "operation": operation},
                )
            )
        else:
            if not tbl_policy.allows_operation(operation):
                violations.append(
                    Violation(
                        stage="table",
                        code="OPERATION_NOT_ALLOWED",
                        message=(
                            f"Operation '{operation}' is not permitted on table '{target_table}'. "
                            f"Allowed operations: {sorted(tbl_policy.operations)}."
                        ),
                        details={
                            "table": target_table,
                            "operation": operation,
                            "allowed_operations": sorted(tbl_policy.operations),
                        },
                    )
                )
            if (
                operation == "INSERT"
                and isinstance(ast, exp.Insert)
                and ast.args.get("conflict") is not None
                and not tbl_policy.allows_operation("UPDATE")
            ):
                violations.append(
                    Violation(
                        stage="table",
                        code="OPERATION_NOT_ALLOWED",
                        message=f"UPSERT requires UPDATE permission on table '{target_table}'.",
                        details={"table": target_table, "operation": "UPDATE"},
                    )
                )
            if (
                operation in ("INSERT", "UPDATE")
                and ast.args.get("returning") is not None
                and not tbl_policy.allows_operation("SELECT")
            ):
                violations.append(
                    Violation(
                        stage="table",
                        code="OPERATION_NOT_ALLOWED",
                        message=f"RETURNING clause requires SELECT permission on table '{target_table}'.",
                        details={"table": target_table, "operation": "SELECT"},
                    )
                )

    # Validate all tables read in SELECT/FROM/JOIN/subqueries/CTEs
    read_tables: set[str] = set()
    for select_node in ast.find_all(exp.Select):
        _, scope_tables = extract_scope_table_bindings(select_node, cte_names)
        read_tables.update(scope_tables)

    if operation == "UPDATE" and isinstance(ast, exp.Update):
        # Extra tables in UPDATE FROM / JOIN (other than target_table) are read tables
        _, update_tables = extract_scope_table_bindings(ast, cte_names)
        for tbl in update_tables:
            if tbl != target_table:
                read_tables.add(tbl)

    for tbl in physical_tables:
        if tbl not in policy.tables:
            if tbl != target_table:  # avoid duplicate unauthorized violation on target_table
                violations.append(
                    Violation(
                        stage="table",
                        code="UNAUTHORIZED_TABLE",
                        message=f"Table '{tbl}' is not in the allowlist.",
                        details={"table": tbl},
                    )
                )
            continue
        tbl_policy = policy.tables[tbl]
        if tbl in read_tables and not tbl_policy.allows_operation("SELECT"):
            violations.append(
                Violation(
                    stage="table",
                    code="OPERATION_NOT_ALLOWED",
                    message=(
                        f"Table '{tbl}' cannot be read (SELECT is not in allowed operations "
                        f"{sorted(tbl_policy.operations)})."
                    ),
                    details={"table": tbl, "operation": "SELECT"},
                )
            )

    notes.append(f"Validated physical tables: {physical_tables}.")
    return (
        {
            "tables": physical_tables,
            "target_table": target_table,
            "cte_names": sorted(cte_names),
        },
        violations,
        notes,
    )
