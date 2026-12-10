"""Stage 4: column allowlists, wildcard blocking and INSERT/UPDATE value constraints."""

from __future__ import annotations

import re

from sqlglot import exp

from queryrail.ast_utils import (
    NON_LITERAL,
    extract_cte_names,
    extract_literal_value,
    extract_scope_table_bindings,
)
from queryrail.models import ColumnRule, GuardrailPolicy, TablePolicy, Violation
from queryrail.stages._common import get_insert_target_table, get_update_target_table


def _collect_cte_output_columns(ast: exp.Expression) -> dict[str, set[str]]:
    """Map CTE alias name -> projected column/alias names exposed by the CTE."""
    cte_cols: dict[str, set[str]] = {}
    for cte in ast.find_all(exp.CTE):
        alias = cte.alias_or_name.lower()
        if not alias or cte.this is None:
            continue
        cols: set[str] = set()
        if isinstance(cte.this, exp.Select):
            for proj in cte.this.expressions:
                if isinstance(proj, exp.Alias) and proj.alias:
                    cols.add(proj.alias.lower())
                elif isinstance(proj, exp.Column) and proj.name:
                    cols.add(proj.name.lower())
        cte_cols[alias] = cols
    return cte_cols


def _collect_select_projection_aliases(select_node: exp.Select) -> set[str]:
    aliases: set[str] = set()
    for proj in select_node.expressions:
        if isinstance(proj, exp.Alias) and proj.alias:
            aliases.add(proj.alias.lower())
    return aliases


def _validate_column_value_against_rule(
    table_name: str,
    column_name: str,
    expr: exp.Expression,
    rule: ColumnRule,
    operation: str,
) -> list[Violation]:
    """Validate literal values written during INSERT or UPDATE against ColumnRule."""
    violations: list[Violation] = []
    val = extract_literal_value(expr)
    if val is NON_LITERAL:
        if rule.constrains_value and not rule.allow_non_literal:
            violations.append(
                Violation(
                    stage="column",
                    code="NON_LITERAL_VALUE",
                    message=(
                        f"Column '{table_name}.{column_name}' has value constraints, so {operation} "
                        f"must write a literal; got expression '{expr.sql()}'."
                    ),
                    details={"table": table_name, "column": column_name, "expression": expr.sql()},
                )
            )
        return violations

    if val is None:
        if rule.disallow_null:
            violations.append(
                Violation(
                    stage="column",
                    code="NULL_NOT_ALLOWED",
                    message=f"Column '{table_name}.{column_name}' cannot be set to NULL on {operation}.",
                    details={"table": table_name, "column": column_name},
                )
            )
        return violations

    if rule.allowed_values is not None and val not in rule.allowed_values:
        violations.append(
            Violation(
                stage="column",
                code="VALUE_NOT_IN_ALLOWLIST",
                message=(
                    f"Value {val!r} for '{table_name}.{column_name}' is not allowed. "
                    f"Permitted values: {sorted(rule.allowed_values, key=str)}."
                ),
                details={"table": table_name, "column": column_name, "value": val},
            )
        )

    if rule.min_value is not None and isinstance(val, (int, float)) and not isinstance(val, bool):
        if val < rule.min_value:
            violations.append(
                Violation(
                    stage="column",
                    code="VALUE_BELOW_MIN",
                    message=(
                        f"Value {val} for '{table_name}.{column_name}' is below minimum {rule.min_value}."
                    ),
                    details={
                        "table": table_name,
                        "column": column_name,
                        "value": val,
                        "min": rule.min_value,
                    },
                )
            )

    if rule.max_value is not None and isinstance(val, (int, float)) and not isinstance(val, bool):
        if val > rule.max_value:
            violations.append(
                Violation(
                    stage="column",
                    code="VALUE_ABOVE_MAX",
                    message=(
                        f"Value {val} for '{table_name}.{column_name}' exceeds maximum {rule.max_value}."
                    ),
                    details={
                        "table": table_name,
                        "column": column_name,
                        "value": val,
                        "max": rule.max_value,
                    },
                )
            )

    if rule.max_length is not None and isinstance(val, str) and len(val) > rule.max_length:
        violations.append(
            Violation(
                stage="column",
                code="VALUE_TOO_LONG",
                message=(
                    f"String length {len(val)} for '{table_name}.{column_name}' "
                    f"exceeds max_length={rule.max_length}."
                ),
                details={
                    "table": table_name,
                    "column": column_name,
                    "length": len(val),
                    "max_length": rule.max_length,
                },
            )
        )

    if rule.regex is not None and isinstance(val, str):
        if re.fullmatch(rule.regex, val) is None:
            violations.append(
                Violation(
                    stage="column",
                    code="VALUE_REGEX_MISMATCH",
                    message=(
                        f"Value for '{table_name}.{column_name}' does not match "
                        f"required pattern '{rule.regex}'."
                    ),
                    details={"table": table_name, "column": column_name, "regex": rule.regex},
                )
            )

    return violations


def _iter_direct_columns(scope_node: exp.Expression) -> list[exp.Column]:
    """Collect Column nodes directly inside a single query scope (not inside nested subqueries)."""
    cols: list[exp.Column] = []

    def _walk(node: exp.Expression) -> None:
        if node is not scope_node and isinstance(node, (exp.Select, exp.Subquery, exp.CTE, exp.Union)):
            return
        if isinstance(node, exp.Column):
            cols.append(node)
            return
        for child in node.iter_expressions():
            _walk(child)

    _walk(scope_node)
    return cols


def _validate_select_columns(
    select_node: exp.Select,
    policy: GuardrailPolicy,
    cte_names: set[str],
    cte_columns: dict[str, set[str]],
) -> list[Violation]:
    violations: list[Violation] = []
    alias_map, physical_tables = extract_scope_table_bindings(select_node, cte_names)
    proj_aliases = _collect_select_projection_aliases(select_node)

    # 1. Check SELECT * and SELECT alias.*
    for proj in select_node.expressions:
        is_star = isinstance(proj, exp.Star) or (
            isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star)
        )
        if not is_star:
            continue

        if isinstance(proj, exp.Column) and proj.table:
            qualifier = proj.table.lower()
            target = alias_map.get(qualifier, qualifier)
            tbl_policy = policy.tables.get(target)
            allowed_star = policy.safety.allow_select_star or (
                tbl_policy is not None and tbl_policy.allow_select_star
            )
        else:
            allowed_star = policy.safety.allow_select_star or (
                bool(physical_tables)
                and all(
                    (tp := policy.tables.get(t)) is not None and tp.allow_select_star for t in physical_tables
                )
            )
        if not allowed_star:
            violations.append(
                Violation(
                    stage="column",
                    code="SELECT_STAR_FORBIDDEN",
                    message="Wildcard SELECT * is not allowed; specify permitted columns explicitly.",
                )
            )

    # 2. Check all column references in this SELECT scope
    for col in _iter_direct_columns(select_node):
        if isinstance(col.this, exp.Star):
            continue
        col_name = col.name.lower()
        if not col_name:
            continue

        if col.table:
            qualifier = col.table.lower()
            resolved_table = alias_map.get(qualifier)
            if resolved_table is None:
                violations.append(
                    Violation(
                        stage="column",
                        code="UNKNOWN_TABLE_ALIAS",
                        message=f"Column '{col.sql()}' references unknown table/alias '{qualifier}'.",
                        details={"column": col.sql()},
                    )
                )
                continue
            if resolved_table in cte_names:
                cte_allowed = cte_columns.get(resolved_table, set())
                if cte_allowed and col_name not in cte_allowed:
                    violations.append(
                        Violation(
                            stage="column",
                            code="UNAUTHORIZED_COLUMN",
                            message=f"Column '{col_name}' is not exposed by CTE '{resolved_table}'.",
                            details={"table": resolved_table, "column": col_name},
                        )
                    )
                continue
            tbl_policy = policy.tables.get(resolved_table)
            if tbl_policy is not None and col_name not in tbl_policy.read_columns:
                violations.append(
                    Violation(
                        stage="column",
                        code="UNAUTHORIZED_COLUMN",
                        message=(
                            f"Column '{col_name}' is not permitted for SELECT on table '{resolved_table}'."
                        ),
                        details={"table": resolved_table, "column": col_name},
                    )
                )
        else:
            # Unqualified column: a SELECT output alias (ORDER BY / GROUP BY), a CTE column,
            # or a physical table column.
            if col_name in proj_aliases:
                continue
            cte_refs = [t for t in alias_map.values() if t in cte_names]
            if any(col_name in cte_columns.get(c, set()) for c in cte_refs):
                continue
            known_physical = [t for t in physical_tables if t in policy.tables]
            if not known_physical:
                continue
            if not any(col_name in policy.tables[t].read_columns for t in known_physical):
                violations.append(
                    Violation(
                        stage="column",
                        code="UNAUTHORIZED_COLUMN",
                        message=(
                            f"Column '{col_name}' is not in permitted read columns "
                            f"for tables {known_physical}."
                        ),
                        details={"tables": known_physical, "column": col_name},
                    )
                )

    return violations


def _validate_insert_columns(
    insert_ast: exp.Insert,
    policy: GuardrailPolicy,
) -> list[Violation]:
    violations: list[Violation] = []
    target_table = get_insert_target_table(insert_ast)
    if target_table is None or target_table not in policy.tables:
        return violations

    tbl_policy = policy.tables[target_table]
    scope_col = policy.resolve_scope_column(target_table)

    schema_node = insert_ast.this
    if not isinstance(schema_node, exp.Schema) or not schema_node.expressions:
        violations.append(
            Violation(
                stage="column",
                code="INSERT_COLUMNS_REQUIRED",
                message=f"INSERT into '{target_table}' must explicitly specify target column names.",
                details={"table": target_table},
            )
        )
        return violations

    insert_cols = [ident.name.lower() for ident in schema_node.expressions]
    permitted = set(tbl_policy.insert_columns)
    if scope_col:
        permitted.add(scope_col)

    for col in insert_cols:
        if col not in permitted:
            violations.append(
                Violation(
                    stage="column",
                    code="UNAUTHORIZED_INSERT_COLUMN",
                    message=(
                        f"Column '{col}' is not permitted for INSERT on table '{target_table}'. "
                        f"Allowed: {sorted(tbl_policy.insert_columns)}."
                    ),
                    details={"table": target_table, "column": col},
                )
            )

    missing_required = sorted(tbl_policy.required_insert_columns - set(insert_cols))
    if missing_required:
        violations.append(
            Violation(
                stage="column",
                code="MISSING_REQUIRED_COLUMN",
                message=(f"INSERT into '{target_table}' is missing required columns: {missing_required}."),
                details={"table": target_table, "missing_columns": missing_required},
            )
        )

    values_node = insert_ast.expression
    if isinstance(values_node, exp.Values):
        rows = values_node.expressions
        if len(rows) > tbl_policy.max_insert_rows:
            violations.append(
                Violation(
                    stage="column",
                    code="TOO_MANY_INSERT_ROWS",
                    message=(
                        f"INSERT specifies {len(rows)} rows, "
                        f"exceeding max_insert_rows={tbl_policy.max_insert_rows}."
                    ),
                    details={
                        "table": target_table,
                        "row_count": len(rows),
                        "max": tbl_policy.max_insert_rows,
                    },
                )
            )
        for row_idx, row in enumerate(rows):
            if not isinstance(row, exp.Tuple):
                continue
            if len(row.expressions) != len(insert_cols):
                violations.append(
                    Violation(
                        stage="column",
                        code="INSERT_VALUE_COUNT_MISMATCH",
                        message=(
                            f"INSERT row {row_idx + 1} has {len(row.expressions)} values, "
                            f"expected {len(insert_cols)}."
                        ),
                        details={"row": row_idx + 1},
                    )
                )
                continue
            for col_name, val_expr in zip(insert_cols, row.expressions, strict=True):
                rule = tbl_policy.column_rules.get(col_name)
                if rule is not None:
                    violations.extend(
                        _validate_column_value_against_rule(target_table, col_name, val_expr, rule, "INSERT")
                    )

    elif isinstance(values_node, exp.Select):
        projections = [p.this if isinstance(p, exp.Alias) else p for p in values_node.expressions]
        has_star = any(
            isinstance(p, exp.Star) or (isinstance(p, exp.Column) and isinstance(p.this, exp.Star))
            for p in projections
        )
        if has_star:
            # Column positions are unknown, so nothing can be verified: treat as non-literal.
            projections = [exp.Star() for _ in insert_cols]
        if len(projections) != len(insert_cols):
            violations.append(
                Violation(
                    stage="column",
                    code="INSERT_VALUE_COUNT_MISMATCH",
                    message=(
                        f"INSERT ... SELECT yields {len(projections)} columns, expected {len(insert_cols)}."
                    ),
                    details={"table": target_table},
                )
            )
        else:
            for col_name, proj in zip(insert_cols, projections, strict=True):
                rule = tbl_policy.column_rules.get(col_name)
                if rule is not None:
                    violations.extend(
                        _validate_column_value_against_rule(target_table, col_name, proj, rule, "INSERT")
                    )

    # Validate ON CONFLICT DO UPDATE assignments if upsert is enabled
    conflict = insert_ast.args.get("conflict")
    if isinstance(conflict, exp.OnConflict) and conflict.expressions:
        violations.extend(
            _validate_update_assignments(target_table, tbl_policy, scope_col, conflict.expressions)
        )

    # Validate RETURNING columns if present
    returning = insert_ast.args.get("returning")
    if isinstance(returning, exp.Returning):
        violations.extend(_validate_returning_columns(target_table, tbl_policy, returning))

    return violations


def _validate_update_assignments(
    target_table: str,
    tbl_policy: TablePolicy,
    scope_col: str | None,
    assignments: list[exp.Expression],
) -> list[Violation]:
    violations: list[Violation] = []
    if len(assignments) > tbl_policy.max_update_assignments:
        violations.append(
            Violation(
                stage="column",
                code="TOO_MANY_UPDATE_ASSIGNMENTS",
                message=(
                    f"UPDATE modifies {len(assignments)} columns, exceeding "
                    f"max_update_assignments={tbl_policy.max_update_assignments}."
                ),
                details={"table": target_table, "count": len(assignments)},
            )
        )

    for item in assignments:
        if not isinstance(item, exp.EQ) or not isinstance(item.this, exp.Column):
            violations.append(
                Violation(
                    stage="column",
                    code="INVALID_UPDATE_ASSIGNMENT",
                    message=f"Unsupported UPDATE SET expression '{item.sql()}'.",
                )
            )
            continue

        col_name = item.this.name.lower()
        if scope_col and col_name == scope_col:
            violations.append(
                Violation(
                    stage="column",
                    code="SCOPE_COLUMN_IMMUTABLE",
                    message=f"Scope column '{scope_col}' cannot be modified in UPDATE SET.",
                    details={"table": target_table, "column": col_name},
                )
            )
            continue

        rule = tbl_policy.column_rules.get(col_name)
        if rule is not None and rule.immutable:
            violations.append(
                Violation(
                    stage="column",
                    code="IMMUTABLE_COLUMN_UPDATE",
                    message=f"Column '{target_table}.{col_name}' is marked immutable and cannot be updated.",
                    details={"table": target_table, "column": col_name},
                )
            )
            continue

        if col_name not in tbl_policy.update_columns:
            violations.append(
                Violation(
                    stage="column",
                    code="UNAUTHORIZED_UPDATE_COLUMN",
                    message=(
                        f"Column '{col_name}' is not permitted for UPDATE on table '{target_table}'. "
                        f"Allowed: {sorted(tbl_policy.update_columns)}."
                    ),
                    details={"table": target_table, "column": col_name},
                )
            )
            continue

        # Any column read on RHS of SET must be readable
        if item.expression is not None:
            for rhs_col in item.expression.find_all(exp.Column):
                rhs_name = rhs_col.name.lower()
                if rhs_name not in tbl_policy.read_columns and rhs_name not in tbl_policy.update_columns:
                    violations.append(
                        Violation(
                            stage="column",
                            code="UNAUTHORIZED_COLUMN",
                            message=(
                                f"UPDATE expression references unreadable column '{rhs_name}' "
                                f"on '{target_table}'."
                            ),
                            details={"table": target_table, "column": rhs_name},
                        )
                    )
            if rule is not None:
                violations.extend(
                    _validate_column_value_against_rule(
                        target_table, col_name, item.expression, rule, "UPDATE"
                    )
                )

    return violations


def _validate_returning_columns(
    target_table: str,
    tbl_policy: TablePolicy,
    returning: exp.Returning,
) -> list[Violation]:
    violations: list[Violation] = []
    for expr in returning.expressions:
        if isinstance(expr, exp.Star) or (isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star)):
            if not tbl_policy.allow_select_star:
                violations.append(
                    Violation(
                        stage="column",
                        code="SELECT_STAR_FORBIDDEN",
                        message="RETURNING * is forbidden when allow_select_star=False.",
                    )
                )
        else:
            for col in expr.find_all(exp.Column):
                if col.name.lower() not in tbl_policy.read_columns:
                    violations.append(
                        Violation(
                            stage="column",
                            code="UNAUTHORIZED_COLUMN",
                            message=(
                                f"RETURNING column '{col.name.lower()}' is not in read_columns "
                                f"for '{target_table}'."
                            ),
                            details={"table": target_table, "column": col.name.lower()},
                        )
                    )
    return violations


def _validate_update_columns(
    update_ast: exp.Update,
    policy: GuardrailPolicy,
    cte_names: set[str],
) -> list[Violation]:
    violations: list[Violation] = []
    target_table = get_update_target_table(update_ast)
    if target_table is None or target_table not in policy.tables:
        return violations

    tbl_policy = policy.tables[target_table]
    scope_col = policy.resolve_scope_column(target_table)

    # 1. SET assignments
    violations.extend(
        _validate_update_assignments(target_table, tbl_policy, scope_col, update_ast.expressions)
    )

    # 2. WHERE filter columns
    alias_map, _ = extract_scope_table_bindings(update_ast, cte_names)
    where = update_ast.args.get("where")
    if isinstance(where, exp.Where) and where.this is not None:
        allowed_filter_cols = set(tbl_policy.read_columns)
        if tbl_policy.primary_key:
            allowed_filter_cols.add(tbl_policy.primary_key)
        if scope_col:
            allowed_filter_cols.add(scope_col)

        for col in _iter_direct_columns(where):
            col_name = col.name.lower()
            if col.table:
                tbl = alias_map.get(col.table.lower())
                if tbl is None:
                    violations.append(
                        Violation(
                            stage="column",
                            code="UNKNOWN_TABLE_ALIAS",
                            message=f"WHERE column '{col.sql()}' references unknown alias '{col.table}'.",
                        )
                    )
                    continue
                tp = policy.tables.get(tbl)
                if tbl == target_table:
                    if col_name not in allowed_filter_cols:
                        violations.append(
                            Violation(
                                stage="column",
                                code="UNAUTHORIZED_COLUMN",
                                message=f"Column '{col_name}' cannot be filtered in UPDATE WHERE on '{tbl}'.",
                                details={"table": tbl, "column": col_name},
                            )
                        )
                elif tp is not None and col_name not in tp.read_columns:
                    violations.append(
                        Violation(
                            stage="column",
                            code="UNAUTHORIZED_COLUMN",
                            message=f"Column '{col_name}' is not readable on '{tbl}'.",
                            details={"table": tbl, "column": col_name},
                        )
                    )
            elif col_name not in allowed_filter_cols:
                violations.append(
                    Violation(
                        stage="column",
                        code="UNAUTHORIZED_COLUMN",
                        message=(
                            f"Column '{col_name}' cannot be filtered in UPDATE WHERE on '{target_table}'."
                        ),
                        details={"table": target_table, "column": col_name},
                    )
                )

    returning = update_ast.args.get("returning")
    if isinstance(returning, exp.Returning):
        violations.extend(_validate_returning_columns(target_table, tbl_policy, returning))

    return violations


def validate_stage_columns(
    ast: exp.Expression,
    operation: str,
    policy: GuardrailPolicy,
) -> tuple[list[Violation], list[str]]:
    """Enforce column allowlists, forbid SELECT *, and check INSERT/UPDATE value rules."""
    violations: list[Violation] = []
    notes: list[str] = []

    cte_names = extract_cte_names(ast)
    cte_columns = _collect_cte_output_columns(ast)

    if operation == "INSERT" and isinstance(ast, exp.Insert):
        violations.extend(_validate_insert_columns(ast, policy))
    elif operation == "UPDATE" and isinstance(ast, exp.Update):
        violations.extend(_validate_update_columns(ast, policy, cte_names))

    for select_node in ast.find_all(exp.Select):
        violations.extend(_validate_select_columns(select_node, policy, cte_names, cte_columns))

    notes.append("Checked projection wildcards, read/write column allowlists, and column value rules.")
    return violations, notes
