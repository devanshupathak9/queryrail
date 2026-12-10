"""Reusable starter policy builders for common Text-to-SQL architectures."""

from __future__ import annotations

from collections.abc import Iterable

from queryrail.models import GuardrailPolicy, SafetyPolicy, TablePolicy


def strict_read_only_policy(
    tables: dict[str, Iterable[str]],
    *,
    dialect: str = "postgres",
    scope_column: str | None = "tenant_id",
    allow_joins: bool = False,
    max_limit: int = 200,
) -> GuardrailPolicy:
    """Create a strict SELECT-only policy with mandatory scope filtering and row limits."""
    table_policies = {
        name: TablePolicy(
            name=name,
            operations=frozenset({"SELECT"}),
            read_columns=frozenset(cols),
            scope_column=scope_column,
            require_scope=scope_column is not None,
        )
        for name, cols in tables.items()
    }
    return GuardrailPolicy(
        tables=table_policies,
        dialect=dialect,
        scope_column=scope_column,
        scope_mode="strict",
        safety=SafetyPolicy(
            allow_joins=allow_joins,
            allow_subqueries=False,
            allow_ctes=False,
            require_limit=True,
            max_limit=max_limit,
        ),
    )


def scoped_crud_policy(
    tables: dict[str, TablePolicy],
    *,
    dialect: str = "postgres",
    scope_column: str = "tenant_id",
    enforce_scope: bool = False,
    auto_inject_scope_on_insert: bool = False,
    allow_joins: bool = True,
    max_limit: int = 500,
) -> GuardrailPolicy:
    """Create a multi-tenant policy supporting selective SELECT/INSERT/UPDATE per table."""
    return GuardrailPolicy(
        tables=tables,
        dialect=dialect,
        scope_column=scope_column,
        scope_mode="enforce" if enforce_scope else "strict",
        auto_inject_scope_on_insert=auto_inject_scope_on_insert,
        safety=SafetyPolicy(
            allow_joins=allow_joins,
            max_joins=2,
            allow_subqueries=False,
            allow_ctes=True,
            require_limit=False,
            max_limit=max_limit,
            auto_limit=True,
        ),
    )
