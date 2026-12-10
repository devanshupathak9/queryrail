"""Helpers shared by several validation stages."""

from __future__ import annotations

from sqlglot import exp


def get_insert_target_table(insert_ast: exp.Insert) -> str | None:
    target = insert_ast.this
    if isinstance(target, exp.Schema) and isinstance(target.this, exp.Table):
        return target.this.name.lower()
    if isinstance(target, exp.Table):
        return target.name.lower()
    return None


def get_update_target_table(update_ast: exp.Update) -> str | None:
    if isinstance(update_ast.this, exp.Table):
        return update_ast.this.name.lower()
    return None
