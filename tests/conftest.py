"""Shared fixtures for the QueryRail test suite."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from queryrail import ColumnRule, GuardrailPolicy, QueryRail, SafetyPolicy, TablePolicy

SCOPE = {"tenant_id": 1}

GuardFactory = Callable[..., QueryRail]


def build_policy(
    *,
    orders_rules: dict[str, ColumnRule] | None = None,
    safety: dict[str, Any] | None = None,
    **policy_kwargs: Any,
) -> GuardrailPolicy:
    """A small multi-tenant policy: writable ``orders``, read-only ``customers``, global ``countries``."""
    safety_args: dict[str, Any] = {"allow_joins": True, "require_limit": False}
    safety_args.update(safety or {})
    rules = (
        orders_rules
        if orders_rules is not None
        else {
            "status": ColumnRule(allowed_values={"pending", "confirmed", "cancelled"}),
            "total": ColumnRule(min_value=0, max_value=1000),
            "notes": ColumnRule(max_length=50),
        }
    )
    return GuardrailPolicy(
        tables={
            "orders": TablePolicy(
                name="orders",
                operations=frozenset({"SELECT", "INSERT", "UPDATE"}),
                read_columns=frozenset({"id", "tenant_id", "customer_id", "status", "total", "notes"}),
                insert_columns=frozenset({"customer_id", "status", "total", "notes"}),
                update_columns=frozenset({"status", "total", "notes"}),
                column_rules=rules,
            ),
            "customers": TablePolicy(
                name="customers",
                read_columns=frozenset({"id", "tenant_id", "name", "comment"}),
            ),
            "countries": TablePolicy(
                name="countries",
                read_columns=frozenset({"code", "name"}),
                require_scope=False,
            ),
        },
        safety=SafetyPolicy(**safety_args),
        **policy_kwargs,
    )


@pytest.fixture
def make_guard() -> GuardFactory:
    """Factory: ``make_guard(safety={...}, scope_mode="enforce", orders_rules={...}, ...)``."""

    def _make(**kwargs: Any) -> QueryRail:
        return QueryRail(build_policy(**kwargs))

    return _make


@pytest.fixture
def guard(make_guard: GuardFactory) -> QueryRail:
    return make_guard()
