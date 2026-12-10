"""Stage 5: mandatory server-provided tenant / ID scoping (strict check or AST rewrite)."""

from __future__ import annotations

from typing import Any

from sqlglot import exp

from queryrail.ast_utils import (
    NON_LITERAL,
    extract_cte_names,
    extract_literal_value,
    is_same_scalar,
    make_literal_node,
    split_conjuncts,
    unwrap_parens,
)
from queryrail.models import GuardrailPolicy, Violation
from queryrail.stages._common import get_insert_target_table, get_update_target_table


def _matches_scope_conjunct(
    conjunct: exp.Expression,
    scope_col: str,
    expected_id: Any,
    table_qualifier: str | None,
    require_qualified: bool,
) -> tuple[bool, bool]:
    """
    Check if a single top-level conjunct enforces `scope_col = expected_id`.

    Returns:
        (matched, explicit_mismatch)
    """
    expr = unwrap_parens(conjunct)
    if isinstance(expr, exp.EQ) and isinstance(expr.this, exp.Column):
        col = expr.this
        rhs = expr.expression
    elif isinstance(expr, exp.EQ) and isinstance(expr.expression, exp.Column):
        col = expr.expression
        rhs = expr.this
    else:
        # Check if scope_col is misused inside OR/IN/NEQ/LIKE etc. with mismatching values
        for inner_col in expr.find_all(exp.Column):
            if inner_col.name.lower() == scope_col:
                # Could be an OR bypass or IN(...) with multiple/wrong tenants
                if isinstance(expr, exp.Or):
                    return False, False
                if isinstance(expr, exp.In) and expr.this is inner_col:
                    vals = [extract_literal_value(e) for e in expr.expressions]
                    if len(vals) != 1 or not is_same_scalar(vals[0], expected_id):
                        return False, True
        return False, False

    if col.name.lower() != scope_col:
        return False, False

    if col.table:
        if table_qualifier and col.table.lower() != table_qualifier.lower():
            return False, False
    elif require_qualified:
        return False, False

    literal_val = extract_literal_value(rhs)
    if literal_val is NON_LITERAL or not is_same_scalar(literal_val, expected_id):
        return False, True
    return True, False


def _has_or_with_scope_column(where_expr: exp.Expression, scope_col: str) -> bool:
    for or_node in where_expr.find_all(exp.Or):
        for col in or_node.find_all(exp.Column):
            if col.name.lower() == scope_col:
                return True
    return False


def _inject_scope_predicate(
    scope_node: exp.Expression,
    qualifier: str | None,
    scope_col: str,
    expected_id: Any,
) -> None:
    col_node = (
        exp.Column(this=exp.to_identifier(scope_col), table=exp.to_identifier(qualifier))
        if qualifier
        else exp.Column(this=exp.to_identifier(scope_col))
    )
    predicate = exp.EQ(this=col_node, expression=make_literal_node(expected_id))
    where = scope_node.args.get("where")
    if isinstance(where, exp.Where) and where.this is not None:
        existing = exp.Paren(this=where.this) if isinstance(unwrap_parens(where.this), exp.Or) else where.this
        where.set("this", exp.And(this=existing, expression=predicate))
    else:
        scope_node.set("where", exp.Where(this=predicate))


def _scope_references_in_node(
    scope_node: exp.Select | exp.Update,
    cte_names: set[str],
) -> list[tuple[str, str]]:
    """Return list of (qualifier_to_use, physical_table_name) for tables in this scope."""
    refs: list[tuple[str, str]] = []

    def _visit(node: exp.Expression) -> None:
        if node is not scope_node and isinstance(node, (exp.Select, exp.Subquery, exp.CTE, exp.Union)):
            return
        if isinstance(node, exp.Table):
            tbl = node.name.lower()
            if tbl and tbl not in cte_names:
                qual = node.alias.lower() if node.alias else tbl
                refs.append((qual, tbl))
            return
        for child in node.iter_expressions():
            _visit(child)

    _visit(scope_node)
    return refs


def _validate_where_scope_for_node(
    scope_node: exp.Select | exp.Update,
    policy: GuardrailPolicy,
    scope: dict[str, Any],
    cte_names: set[str],
) -> tuple[list[Violation], bool]:
    violations: list[Violation] = []
    rewritten = False

    refs = _scope_references_in_node(scope_node, cte_names)
    scoped_refs: list[tuple[str, str, str, Any]] = []
    for qual, tbl in refs:
        scope_col = policy.resolve_scope_column(tbl)
        if not scope_col:
            continue
        if scope_col not in scope or scope[scope_col] is None:
            violations.append(
                Violation(
                    stage="scope",
                    code="MISSING_RUNTIME_SCOPE",
                    message=(
                        f"Table '{tbl}' requires runtime scope key '{scope_col}', "
                        "which was not provided by the server."
                    ),
                    details={"table": tbl, "scope_column": scope_col},
                )
            )
            continue
        scoped_refs.append((qual, tbl, scope_col, scope[scope_col]))

    if not scoped_refs:
        return violations, rewritten

    multi_scoped = len(scoped_refs) > 1
    where = scope_node.args.get("where")
    where_expr = where.this if isinstance(where, exp.Where) else None
    conjuncts = split_conjuncts(where_expr) if where_expr is not None else []

    for qual, tbl, scope_col, expected_id in scoped_refs:
        matched = False
        mismatch = False
        for conj in conjuncts:
            m, mis = _matches_scope_conjunct(
                conj,
                scope_col=scope_col,
                expected_id=expected_id,
                table_qualifier=qual,
                require_qualified=multi_scoped,
            )
            if mis:
                mismatch = True
            if m:
                matched = True

        if mismatch:
            violations.append(
                Violation(
                    stage="scope",
                    code="SCOPE_MISMATCH",
                    message=(
                        f"Query contains a mismatching or dynamic filter on scope column '{scope_col}' "
                        f"for table '{tbl}'; expected {expected_id!r}."
                    ),
                    details={"table": tbl, "scope_column": scope_col},
                )
            )
            continue

        if not matched:
            if where_expr is not None and _has_or_with_scope_column(where_expr, scope_col):
                if policy.scope_mode == "strict":
                    violations.append(
                        Violation(
                            stage="scope",
                            code="SCOPE_DISJUNCTION_BYPASS",
                            message=(
                                f"Scope filter '{scope_col}' for table '{tbl}' cannot appear inside an OR "
                                "disjunction; it must be a top-level conjunctive (AND) filter."
                            ),
                            details={"table": tbl, "scope_column": scope_col},
                        )
                    )
                    continue
            if policy.scope_mode == "enforce":
                _inject_scope_predicate(
                    scope_node,
                    qualifier=qual if (multi_scoped or qual != tbl) else None,
                    scope_col=scope_col,
                    expected_id=expected_id,
                )
                rewritten = True
            else:
                violations.append(
                    Violation(
                        stage="scope",
                        code="MISSING_SCOPE_FILTER",
                        message=(
                            f"Missing mandatory conjunctive filter `{scope_col} = {expected_id!r}` "
                            f"for table '{tbl}'."
                        ),
                        details={"table": tbl, "scope_column": scope_col},
                    )
                )

    return violations, rewritten


def _validate_update_primary_key(
    update_ast: exp.Update,
    policy: GuardrailPolicy,
) -> list[Violation]:
    violations: list[Violation] = []
    target_table = get_update_target_table(update_ast)
    if target_table is None or target_table not in policy.tables:
        return violations
    tbl_policy = policy.tables[target_table]
    if not tbl_policy.require_primary_key_on_update or not tbl_policy.primary_key:
        return violations

    pk = tbl_policy.primary_key
    where = update_ast.args.get("where")
    if not isinstance(where, exp.Where) or where.this is None:
        return violations

    pk_matched = False
    for conj in split_conjuncts(where.this):
        expr = unwrap_parens(conj)
        if isinstance(expr, exp.EQ) and isinstance(expr.this, exp.Column):
            if expr.this.name.lower() == pk and extract_literal_value(expr.expression) is not NON_LITERAL:
                pk_matched = True
                break
        elif isinstance(expr, exp.In) and isinstance(expr.this, exp.Column):
            if expr.this.name.lower() == pk and expr.expressions:
                if all(extract_literal_value(e) is not NON_LITERAL for e in expr.expressions):
                    pk_matched = True
                    break

    if not pk_matched:
        violations.append(
            Violation(
                stage="scope",
                code="MISSING_PRIMARY_KEY_FILTER",
                message=(f"UPDATE on '{target_table}' requires a conjunctive primary key filter on '{pk}'."),
                details={"table": target_table, "primary_key": pk},
            )
        )
    return violations


def _is_star(node: exp.Expression) -> bool:
    return isinstance(node, exp.Star) or (isinstance(node, exp.Column) and isinstance(node.this, exp.Star))


def _validate_upsert_scope(
    insert_ast: exp.Insert,
    policy: GuardrailPolicy,
    target_table: str,
    scope_col: str,
    expected_id: Any,
) -> tuple[list[Violation], bool]:
    """Ensure ``ON CONFLICT DO UPDATE`` can only touch rows inside the caller's scope.

    The inserted row carries the right tenant, but the row it *conflicts with* may
    belong to another tenant; without a scope predicate on the ``DO UPDATE`` the
    upsert would overwrite it.
    """
    conflict = insert_ast.args.get("conflict")
    if not isinstance(conflict, exp.OnConflict) or not conflict.expressions:
        return [], False  # no upsert, or ON CONFLICT DO NOTHING (cannot modify existing rows)

    if conflict.args.get("duplicate"):
        return [
            Violation(
                stage="scope",
                code="UPSERT_SCOPE_UNENFORCEABLE",
                message=(
                    f"ON DUPLICATE KEY UPDATE on '{target_table}' cannot carry a scope filter, so it "
                    "could overwrite another tenant's row; use INSERT ... ON CONFLICT ... DO UPDATE "
                    "... WHERE instead."
                ),
                details={"table": target_table, "scope_column": scope_col},
            )
        ], False

    target = insert_ast.this.this if isinstance(insert_ast.this, exp.Schema) else insert_ast.this
    alias = target.alias.lower() if isinstance(target, exp.Table) and target.alias else None
    qualifier = alias or target_table

    where = conflict.args.get("where")
    conjuncts = split_conjuncts(where.this) if isinstance(where, exp.Where) else []
    matched = False
    mismatch = False
    for conj in conjuncts:
        m, mis = _matches_scope_conjunct(
            conj,
            scope_col=scope_col,
            expected_id=expected_id,
            table_qualifier=qualifier,
            require_qualified=True,
        )
        matched = matched or m
        mismatch = mismatch or mis

    if mismatch:
        return [
            Violation(
                stage="scope",
                code="SCOPE_MISMATCH",
                message=(
                    f"The ON CONFLICT ... WHERE filter on '{scope_col}' for '{target_table}' "
                    f"does not equal the server-provided scope {expected_id!r}."
                ),
                details={"table": target_table, "scope_column": scope_col},
            )
        ], False
    if matched:
        return [], False
    if policy.scope_mode == "enforce":
        _inject_scope_predicate(conflict, qualifier, scope_col, expected_id)
        return [], True
    return [
        Violation(
            stage="scope",
            code="UPSERT_SCOPE_REQUIRED",
            message=(
                f"ON CONFLICT DO UPDATE on '{target_table}' must be restricted with "
                f"`WHERE {qualifier}.{scope_col} = {expected_id!r}` so it cannot modify another "
                "tenant's row."
            ),
            details={"table": target_table, "scope_column": scope_col},
        )
    ], False


def _validate_insert_scope(
    insert_ast: exp.Insert,
    policy: GuardrailPolicy,
    scope: dict[str, Any],
) -> tuple[list[Violation], bool]:
    violations: list[Violation] = []
    rewritten = False

    target_table = get_insert_target_table(insert_ast)
    if target_table is None or target_table not in policy.tables:
        return violations, rewritten

    scope_col = policy.resolve_scope_column(target_table)
    if not scope_col:
        return violations, rewritten

    if scope_col not in scope or scope[scope_col] is None:
        violations.append(
            Violation(
                stage="scope",
                code="MISSING_RUNTIME_SCOPE",
                message=(f"INSERT into '{target_table}' requires runtime scope key '{scope_col}'."),
                details={"table": target_table, "scope_column": scope_col},
            )
        )
        return violations, rewritten

    expected_id = scope[scope_col]
    schema_node = insert_ast.this
    if not isinstance(schema_node, exp.Schema):
        return (
            violations,
            rewritten,
        )  # the column stage already rejects INSERT without a column list

    cols = [ident.name.lower() for ident in schema_node.expressions]

    # "Row sources" each expose `.expressions` holding one value per target column:
    # every tuple of a VALUES list, or the projection list of an INSERT ... SELECT.
    source = insert_ast.expression
    row_sources: list[exp.Expression]
    if isinstance(source, exp.Values):
        row_sources = [row for row in source.expressions if isinstance(row, exp.Tuple)]
    elif isinstance(source, exp.Select) and not any(_is_star(p) for p in source.expressions):
        row_sources = [source]
    else:
        violations.append(
            Violation(
                stage="scope",
                code="INSERT_SCOPE_UNVERIFIABLE",
                message=(
                    f"Cannot verify that rows inserted into '{target_table}' carry "
                    f"{scope_col}={expected_id!r}; use explicit VALUES rows or a plain SELECT "
                    "with an explicit column list."
                ),
                details={"table": target_table, "scope_column": scope_col},
            )
        )
        return violations, rewritten

    if scope_col not in cols:
        if policy.auto_inject_scope_on_insert or policy.scope_mode == "enforce":
            schema_node.append("expressions", exp.to_identifier(scope_col))
            for row_source in row_sources:
                row_source.append("expressions", make_literal_node(expected_id))
            rewritten = True
        else:
            violations.append(
                Violation(
                    stage="scope",
                    code="MISSING_SCOPE_ON_INSERT",
                    message=(f"INSERT into '{target_table}' must include '{scope_col}' = {expected_id!r}."),
                    details={"table": target_table, "scope_column": scope_col},
                )
            )
    else:
        scope_idx = cols.index(scope_col)
        for row_idx, row_source in enumerate(row_sources):
            if scope_idx >= len(row_source.expressions):
                continue  # value-count mismatch is reported by the column stage
            value_expr = row_source.expressions[scope_idx]
            if isinstance(value_expr, exp.Alias):
                value_expr = value_expr.this
            actual = extract_literal_value(value_expr)
            if actual is NON_LITERAL or not is_same_scalar(actual, expected_id):
                violations.append(
                    Violation(
                        stage="scope",
                        code="SCOPE_MISMATCH_ON_INSERT",
                        message=(
                            f"INSERT row {row_idx + 1} has '{scope_col}'={actual!r}; "
                            f"must equal server-provided scope {expected_id!r}."
                        ),
                        details={
                            "table": target_table,
                            "row": row_idx + 1,
                            "scope_column": scope_col,
                        },
                    )
                )

    upsert_violations, upsert_rewritten = _validate_upsert_scope(
        insert_ast, policy, target_table, scope_col, expected_id
    )
    violations.extend(upsert_violations)
    return violations, rewritten or upsert_rewritten


def validate_stage_scope(
    ast: exp.Expression,
    operation: str,
    policy: GuardrailPolicy,
    scope: dict[str, Any] | None,
) -> tuple[bool, list[Violation], list[str]]:
    """Enforce mandatory server-provided ID/tenant scoping across SELECT, INSERT, and UPDATE."""
    violations: list[Violation] = []
    notes: list[str] = []
    rewritten = False
    runtime_scope = {k.strip().lower(): v for k, v in (scope or {}).items()}
    cte_names = extract_cte_names(ast)

    if operation == "INSERT" and isinstance(ast, exp.Insert):
        ins_violations, ins_rewritten = _validate_insert_scope(ast, policy, runtime_scope)
        violations.extend(ins_violations)
        rewritten = rewritten or ins_rewritten

    if operation == "UPDATE" and isinstance(ast, exp.Update):
        upd_violations, upd_rewritten = _validate_where_scope_for_node(ast, policy, runtime_scope, cte_names)
        violations.extend(upd_violations)
        rewritten = rewritten or upd_rewritten
        violations.extend(_validate_update_primary_key(ast, policy))

    for select_node in ast.find_all(exp.Select):
        sel_violations, sel_rewritten = _validate_where_scope_for_node(
            select_node, policy, runtime_scope, cte_names
        )
        violations.extend(sel_violations)
        rewritten = rewritten or sel_rewritten

    notes.append(f"Scope validation completed (mode={policy.scope_mode}, rewritten={rewritten}).")
    return rewritten, violations, notes
