"""Interactive demo showing selective SELECT / INSERT / UPDATE guardrails."""

from queryrail import (
    ColumnRule,
    GuardrailPolicy,
    QueryRail,
    SafetyPolicy,
    TablePolicy,
)


def main() -> None:
    policy = GuardrailPolicy(
        dialect="postgres",
        scope_column="tenant_id",
        scope_mode="strict",
        tables={
            "orders": TablePolicy(
                name="orders",
                operations=frozenset({"SELECT", "UPDATE"}),
                read_columns=frozenset({"id", "tenant_id", "status", "total_amount", "notes"}),
                update_columns=frozenset({"status", "notes"}),
                require_primary_key_on_update=True,
                column_rules={
                    "status": ColumnRule(allowed_values={"pending", "confirmed", "cancelled"}),
                    "notes": ColumnRule(max_length=250),
                },
            ),
            "audit_notes": TablePolicy(
                name="audit_notes",
                operations=frozenset({"SELECT", "INSERT"}),
                read_columns=frozenset({"id", "tenant_id", "title", "severity"}),
                insert_columns=frozenset({"title", "severity"}),
                required_insert_columns=frozenset({"title", "severity"}),
                column_rules={
                    "severity": ColumnRule(allowed_values={"low", "medium", "high"}),
                    "title": ColumnRule(max_length=100, disallow_null=True),
                },
            ),
            "invoices": TablePolicy(
                name="invoices",
                operations=frozenset({"SELECT"}),
                read_columns=frozenset({"id", "tenant_id", "amount_cents", "paid"}),
            ),
        },
        safety=SafetyPolicy(
            allow_joins=False,
            allow_subqueries=False,
            allow_ctes=False,
            require_limit=True,
            max_limit=100,
        ),
    )

    guard = QueryRail(policy)
    ctx = {"tenant_id": 42}

    queries = [
        (
            "Allowed SELECT",
            "SELECT id, status, total_amount FROM orders WHERE tenant_id = 42 LIMIT 10",
        ),
        (
            "Allowed UPDATE",
            "UPDATE orders SET status = 'cancelled', notes = 'Customer requested' WHERE id = 99 AND tenant_id = 42",
        ),
        (
            "Allowed INSERT",
            "INSERT INTO audit_notes (tenant_id, title, severity) VALUES (42, 'Manual check', 'medium')",
        ),
        ("Blocked SELECT *", "SELECT * FROM orders WHERE tenant_id = 42 LIMIT 10"),
        ("Blocked OR bypass", "SELECT id FROM orders WHERE tenant_id = 42 OR 1=1 LIMIT 10"),
        ("Blocked bulk UPDATE", "UPDATE orders SET status = 'cancelled' WHERE tenant_id = 42"),
        (
            "Blocked immutable col",
            "UPDATE orders SET total_amount = 0 WHERE id = 99 AND tenant_id = 42",
        ),
        (
            "Blocked enum value",
            "INSERT INTO audit_notes (tenant_id, title, severity) VALUES (42, 'Bad', 'critical')",
        ),
        ("Blocked write table", "UPDATE invoices SET paid = TRUE WHERE id = 1 AND tenant_id = 42"),
        ("Blocked pg_sleep", "SELECT id, pg_sleep(5) FROM orders WHERE tenant_id = 42 LIMIT 1"),
        (
            "Blocked stacked SQL",
            "SELECT id FROM orders WHERE tenant_id = 42 LIMIT 1; DROP TABLE orders;",
        ),
    ]

    for label, sql in queries:
        res = guard.validate(sql, scope=ctx)
        print(f"--- {label} ---")
        print(res.summary())
        print()


if __name__ == "__main__":
    main()
