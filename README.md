<div align="center">

# QueryRail

**AST-based guardrails for LLM-generated SQL.**
Let an AI agent run `SELECT`, and carefully scoped `INSERT` / `UPDATE`, without letting it touch what it shouldn't.

[![PyPI](https://img.shields.io/pypi/v/queryrail.svg)](https://pypi.org/project/queryrail/)
[![CI](https://github.com/devanshupathak9/queryrail/actions/workflows/ci.yml/badge.svg)](https://github.com/devanshupathak9/queryrail/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-blue.svg)
![Typed](https://img.shields.io/badge/typing-typed-informational.svg)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)

</div>

---

QueryRail sits between your Text-to-SQL model and your database. It parses every generated statement
into an AST with [sqlglot](https://github.com/tobymao/sqlglot), checks it against a declarative
**policy**, and either returns the (possibly rewritten) SQL to execute or a structured list of
violations you can feed back to the model.

```python
result = guard.validate(sql, scope={"tenant_id": "org_42"})
if result.allowed:
    cursor.execute(result.sql)  # always execute result.sql, not the original
else:
    print(result.summary())  # [REJECTED] scope:MISSING_SCOPE_FILTER - ...
```

## Table of contents

- [Why QueryRail](#why-queryrail)
- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Policy reference](#policy-reference)
- [Tenant scoping](#tenant-scoping)
- [Value constraints](#value-constraints)
- [Presets](#presets)
- [JSON policies and the CLI](#json-policies-and-the-cli)
- [Using it with an LLM agent](#using-it-with-an-llm-agent)
- [Violation codes](#violation-codes)
- [Security model and limitations](#security-model-and-limitations)
- [Compatibility](#compatibility)
- [Development](#development)
- [License](#license)

## Why QueryRail

Giving an LLM a database connection means trusting a text generator with `DROP TABLE`, with other
tenants' rows, and with `SELECT pg_sleep(3600)`. Prompt instructions are not a security boundary.

Most SQL checkers stop at "is it a read-only `SELECT`?". QueryRail goes further, so an agent can
also *change data* on tables you choose, within limits you define:

- which tables, columns and operations are allowed (`orders`: `SELECT` + `UPDATE` of `status` only);
- that every query is pinned to the caller's tenant by a **server-supplied** value, as a top-level
  `AND` condition that `OR 1=1` cannot dilute;
- what values may be written (`status IN ('pending', 'cancelled')`, `notes` ≤ 500 chars);
- how big and expensive a query may be (joins, subqueries, row limits, AST size).

Validation is **deterministic, offline and fast** (typically around a millisecond), with no model
call and no database round-trip.

> QueryRail is *defense in depth*. It does not replace a least-privileged database role, row-level
> security or statement timeouts. See [Security model and limitations](#security-model-and-limitations).

## Features

- **Six-stage pipeline** with a structured report per stage and stable violation codes.
- **Per-table operation matrix**: `SELECT`, `INSERT`, `UPDATE` on a per-table basis. `DELETE`, DDL,
  `GRANT`, `COPY`, `CALL`, multi-statement input and every other statement type are always rejected.
- **Column allowlists** for reads, inserts and updates; `SELECT *` blocked; immutable columns.
- **Mandatory tenant / ID scoping**, either *verified* (`strict`) or *injected* (`enforce`), for
  `SELECT`, `UPDATE`, `INSERT`, `INSERT ... SELECT` and upserts.
- **Write-value rules**: allowlists, numeric ranges, max length, regex, `NOT NULL`, literal-only.
- **Safety budgets**: join count and types, subqueries, CTEs, `UNION`, row limits (including
  `FETCH FIRST`), function allow/blocklist, tautology detection, SQL length, AST size.
- **Fails closed**: unparseable input, non-string input, pathological nesting and unexpected
  internal errors all produce a rejection, never an exception or an allow.
- **Dialect-aware** through sqlglot (PostgreSQL, MySQL, SQLite, BigQuery, Snowflake, ...).
- **JSON-serialisable policies and results**, a `queryrail check` CLI, and full type hints (PEP 561).

## Installation

```bash
pip install queryrail
```

To work on QueryRail itself, install from a checkout instead: `pip install -e ".[dev]"`.

Requires Python 3.10+ and `sqlglot>=26.1.0` (installed automatically).

## Quick start

```python
from queryrail import ColumnRule, GuardrailPolicy, QueryRail, SafetyPolicy, TablePolicy

policy = GuardrailPolicy(
    dialect="postgres",
    scope_column="tenant_id",
    scope_mode="strict",  # or "enforce" to inject the tenant filter
    tables={
        "orders": TablePolicy(
            name="orders",
            operations=frozenset({"SELECT", "UPDATE"}),
            read_columns=frozenset({"id", "tenant_id", "status", "total_amount", "notes"}),
            update_columns=frozenset({"status", "notes"}),
            require_primary_key_on_update=True,
            column_rules={
                "status": ColumnRule(allowed_values={"pending", "confirmed", "cancelled"}),
                "notes": ColumnRule(max_length=500),
            },
        ),
        "support_tickets": TablePolicy(
            name="support_tickets",
            operations=frozenset({"SELECT", "INSERT"}),
            read_columns=frozenset({"id", "tenant_id", "subject", "priority"}),
            insert_columns=frozenset({"subject", "priority"}),
            required_insert_columns=frozenset({"subject"}),
            column_rules={
                "priority": ColumnRule(allowed_values={"low", "medium", "high"}),
                "subject": ColumnRule(max_length=120, disallow_null=True),
            },
        ),
    },
    safety=SafetyPolicy(allow_joins=True, max_joins=2, require_limit=True, max_limit=200),
)

guard = QueryRail(policy)
scope = {"tenant_id": "org_42"}  # comes from your auth layer, never from the model

# Allowed: scoped, limited, only allowlisted columns.
ok = guard.validate(
    "SELECT id, status, total_amount FROM orders WHERE tenant_id = 'org_42' LIMIT 20", scope=scope
)
assert ok.allowed

# Allowed: constrained UPDATE pinned to both the tenant and the primary key.
ok = guard.validate(
    "UPDATE orders SET status = 'cancelled' WHERE id = 101 AND tenant_id = 'org_42'", scope=scope
)
assert ok.allowed

# Rejected: the classic `OR 1=1` scope bypass.
bad = guard.validate("SELECT id, status FROM orders WHERE tenant_id = 'org_42' OR 1=1 LIMIT 20", scope=scope)
assert not bad.allowed
print(bad.codes)  # ['SCOPE_DISJUNCTION_BYPASS', 'TAUTOLOGY_DETECTED']

# Rejected: DELETE is never allowed.
assert not guard.validate("DELETE FROM orders WHERE id = 1", scope=scope).allowed
```

A runnable version with more cases lives in [`examples/demo.py`](examples/demo.py), and a complete
JSON policy in [`examples/policy.json`](examples/policy.json).

### The result object

`validate()` returns a `GuardrailResult`:

| Attribute      | Meaning                                                                              |
| -------------- | ------------------------------------------------------------------------------------ |
| `allowed`      | `True` if the query may run.                                                         |
| `action`       | `"allow"`, `"rewrite"` (SQL was modified, e.g. tenant filter or `LIMIT` injected) or `"reject"`. |
| `sql`          | The normalised SQL to execute (`None` when rejected). **Execute this, not the input.** |
| `original_sql` | What you passed in.                                                                  |
| `operation`    | `"SELECT"`, `"INSERT"` or `"UPDATE"` (`None` if it could not be determined).         |
| `violations`   | List of `Violation(stage, code, message, details)`.                                  |
| `codes`        | Just the violation codes, in order.                                                  |
| `stages`       | Per-stage `StageReport(stage, passed, duration_ms, notes)`.                          |
| `summary()`    | One-line human-readable summary.                                                     |
| `to_dict()`    | JSON-serialisable form of everything above.                                          |

### Enforce mode

In `scope_mode="enforce"`, a missing tenant filter is *added* instead of rejected, and
`auto_limit=True` adds a `LIMIT` when needed:

```python
from queryrail import GuardrailPolicy, QueryRail, SafetyPolicy, TablePolicy

guard = QueryRail(
    GuardrailPolicy(
        scope_mode="enforce",
        tables={"orders": TablePolicy(name="orders", read_columns=frozenset({"id", "status"}))},
        safety=SafetyPolicy(require_limit=True, auto_limit=True, max_limit=100),
    )
)
result = guard.validate("SELECT id, status FROM orders WHERE status = 'open'", scope={"tenant_id": "org_42"})
print(result.action)  # rewrite
print(result.sql)  # SELECT id, status FROM orders WHERE status = 'open' AND tenant_id = 'org_42' LIMIT 100
```

Existing *wrong* tenant filters are never "fixed": `WHERE tenant_id = 'other'` is rejected with
`SCOPE_MISMATCH` in both modes.

## How it works

```text
Generated SQL
  │
  ├─ 1. parser     one statement, valid syntax, no comments, length limit
  ├─ 2. statement  SELECT / permitted INSERT / permitted UPDATE; UPDATE needs WHERE; no nested DML
  ├─ 3. table      table allowlist, per-table operation matrix, schema qualifiers
  ├─ 4. column     no SELECT *, read/insert/update allowlists, immutable columns, value rules
  ├─ 5. scope      server-provided tenant / ID filter as a top-level AND (checked or injected)
  └─ 6. safety     functions, joins, CTEs, subqueries, UNION, tautologies, LIMIT, complexity
  │
  ▼
allow · rewrite (modified SQL) · reject (violations)
```

By default QueryRail runs every stage and reports *all* violations, which is the best feedback for
a model that is retrying. Set `fail_fast=True` to stop at the first failing stage. A failed parse
always stops the pipeline.

## Policy reference

A policy is a tree of plain dataclasses; every option has a safe default and is validated when you
construct it (a bad regex or an unknown dialect fails immediately, not at query time).

### `GuardrailPolicy`

| Option                        | Default       | Description                                                                          |
| ----------------------------- | ------------- | ------------------------------------------------------------------------------------ |
| `tables`                      | *required*    | `{name: TablePolicy}` allowlist. Any other table is rejected.                        |
| `dialect`                     | `"postgres"`  | Any [sqlglot dialect](https://sqlglot.com) name.                                     |
| `scope_column`                | `"tenant_id"` | Default scope column. `None` disables scoping globally.                              |
| `scope_mode`                  | `"strict"`    | `"strict"` rejects a missing filter; `"enforce"` injects it.                         |
| `auto_inject_scope_on_insert` | `False`       | Add the scope column to `INSERT`s that omit it.                                      |
| `fail_fast`                   | `False`       | Stop at the first failing stage.                                                     |
| `allowed_schemas`             | `{}`          | Schema qualifiers permitted on table names (e.g. `{"public"}`). See below.           |
| `safety`                      | defaults      | A `SafetyPolicy`.                                                                    |

Table names and columns are matched case-insensitively. Schema- or catalog-qualified names
(`evil.orders`) are rejected unless the schema is in `allowed_schemas`, so they cannot masquerade
as an allowlisted `orders`.

### `TablePolicy`

| Option                        | Default        | Description                                                              |
| ----------------------------- | -------------- | ------------------------------------------------------------------------ |
| `name`                        | *required*     | Table name.                                                              |
| `operations`                  | `{"SELECT"}`   | Any of `SELECT`, `INSERT`, `UPDATE`.                                     |
| `read_columns`                | `{}`           | Columns that may be read (and used in predicates).                       |
| `insert_columns`              | `{}`           | Columns that may be written by `INSERT`.                                 |
| `update_columns`              | `{}`           | Columns that may be changed by `UPDATE`.                                 |
| `required_insert_columns`     | `{}`           | Columns every `INSERT` must provide.                                     |
| `primary_key`                 | `"id"`         | Primary key column name.                                                 |
| `require_primary_key_on_update` | `False`      | `UPDATE` must filter by `primary_key = <literal>`.                       |
| `scope_column`                | `None`         | Per-table override of the policy's scope column.                         |
| `require_scope`               | `True`         | Set `False` for global tables (countries, plans, ...).                   |
| `allow_select_star`           | `False`        | Permit `SELECT *` on this table.                                         |
| `max_insert_rows`             | `10`           | Rows per `INSERT ... VALUES`.                                            |
| `max_update_assignments`      | `10`           | Columns per `UPDATE ... SET`.                                            |
| `column_rules`                | `{}`           | `{column: ColumnRule}`, see [Value constraints](#value-constraints).     |

### `SafetyPolicy`

| Option                  | Default                 | Description                                                                 |
| ----------------------- | ----------------------- | --------------------------------------------------------------------------- |
| `allow_joins`           | `False`                 | Allow joins at all.                                                         |
| `max_joins`             | `2`                     | Maximum joins per query.                                                    |
| `allowed_join_types`    | `{INNER, LEFT, ""}`     | `NATURAL`, `SEMI`, `ANTI`, `CROSS`, ... need an explicit opt-in.            |
| `allow_subqueries`      | `False`                 | Allow nested `SELECT`s.                                                     |
| `max_subquery_depth`    | `1`                     | Maximum nesting when subqueries are allowed.                                |
| `allow_ctes`            | `False`                 | Allow `WITH` clauses (data-modifying CTEs are never allowed).               |
| `allow_unions`          | `False`                 | Allow `UNION` / `INTERSECT` / `EXCEPT`.                                     |
| `allow_comments`        | `False`                 | Allow SQL comments (a common injection hiding place).                       |
| `allow_select_star`     | `False`                 | Global `SELECT *` switch.                                                   |
| `allow_insert_select`   | `False`                 | Allow `INSERT ... SELECT`.                                                  |
| `allow_upsert`          | `False`                 | Allow `ON CONFLICT` / `ON DUPLICATE KEY`.                                   |
| `allow_locking_clauses` | `False`                 | Allow `FOR UPDATE` / `FOR SHARE`.                                           |
| `allowed_functions`     | `None`                  | If set, only these functions may be called.                                 |
| `blocked_functions`     | `DEFAULT_BLOCKED_FUNCTIONS` | Always-rejected functions (`pg_sleep`, `lo_import`, `load_file`, ...). |
| `block_tautologies`     | `True`                  | Reject `1 = 1`, `'a' = 'a'`, `TRUE`, ... in `WHERE`.                        |
| `require_limit`         | `False`                 | `SELECT` must have a `LIMIT`.                                               |
| `max_limit`             | `500`                   | Largest permitted `LIMIT` / `FETCH FIRST`. `None` removes the cap.          |
| `auto_limit`            | `False`                 | Inject a `LIMIT` of `max_limit` when it is missing.                         |
| `max_ast_nodes`         | `300`                   | AST size budget.                                                            |
| `max_where_predicates`  | `15`                    | Predicate budget per `WHERE`.                                               |
| `max_sql_length`        | `20000`                 | Maximum input length in characters (`None` disables).                       |

## Tenant scoping

The scope is a mapping you pass to `validate(sql, scope={...})`. It must come from your
authentication layer. If the model could supply it, it would not be a boundary.

| Statement              | `strict` mode                                                         | `enforce` mode                               |
| ---------------------- | --------------------------------------------------------------------- | -------------------------------------------- |
| `SELECT` / `UPDATE`    | `WHERE` must contain `scope_col = <value>` as a top-level `AND` term. | The predicate is added if absent.            |
| `INSERT ... VALUES`    | The scope column must be present and equal to the scope value.        | Added when `auto_inject_scope_on_insert`.    |
| `INSERT ... SELECT`    | Every produced row must carry the scope value (a forged value is rejected). | The scope column is injected.          |
| `ON CONFLICT DO UPDATE` | Needs `WHERE <table>.<scope_col> = <value>` on the *existing* row. `excluded.<col>` does not count. | The predicate is injected. |

Notes:

- A filter inside an `OR`, or wrapped in `NOT`, never counts (`SCOPE_DISJUNCTION_BYPASS`).
- A wrong value is rejected in both modes (`SCOPE_MISMATCH`); values are compared **type-strictly**,
  so scope `1` does not match `'1'`. Pass the scope with the same type your queries use.
- Sources whose rows cannot be inspected (a `UNION` or a `*` projection feeding an `INSERT`) are
  rejected with `INSERT_SCOPE_UNVERIFIABLE`.
- MySQL's `ON DUPLICATE KEY UPDATE` has no `WHERE`, so tenant safety cannot be proven; it is
  rejected with `UPSERT_SCOPE_UNENFORCEABLE`. Upserts also need `SafetyPolicy(allow_upsert=True)`.
- Use `TablePolicy(require_scope=False)` for global reference tables.

## Value constraints

`ColumnRule` limits what an `INSERT` or `UPDATE` may write to a column:

```python
from queryrail import ColumnRule

ColumnRule(allowed_values={"pending", "confirmed"})  # enum
ColumnRule(min_value=0, max_value=10_000)  # numeric range
ColumnRule(max_length=120, disallow_null=True)  # string length / NOT NULL
ColumnRule(regex=r"[A-Z]{3}-\d{4}")  # full match
ColumnRule(immutable=True)  # may be inserted, never updated
```

**Literal-only by default.** A rule that constrains values can only be checked against literals, so
a right-hand side such as `status = other_column`, `CASE ...`, `'a' || x`, `total * 1000` or
`lower('X')` is rejected with `NON_LITERAL_VALUE`, instead of silently skipping the check. Value-
preserving casts (`'x'::text`, `CAST(5 AS int)`) are unwrapped and checked. If you really want an
expression on a constrained column, opt out per column with `ColumnRule(..., allow_non_literal=True)`.

## Presets

Two builders cover the common architectures:

```python
from queryrail import QueryRail, scoped_crud_policy, strict_read_only_policy

# Read-only analytics: SELECT only, mandatory tenant filter, mandatory LIMIT.
read_only = strict_read_only_policy(
    {"orders": ["id", "tenant_id", "status"], "customers": ["id", "tenant_id", "name"]},
    allow_joins=True,
    max_limit=200,
)
guard = QueryRail(read_only)
```

- `strict_read_only_policy(tables, *, dialect, scope_column, allow_joins, max_limit)`: `tables` maps
  a name to its readable columns.
- `scoped_crud_policy(tables, *, dialect, scope_column, enforce_scope, auto_inject_scope_on_insert,
  allow_joins, max_limit)`: `tables` maps a name to a full `TablePolicy`; CTEs are allowed and
  `auto_limit` is on.

Both return an ordinary `GuardrailPolicy` you can adjust further.

## JSON policies and the CLI

Policies round-trip through JSON, which is handy for configuration files and review:

```python
from queryrail import GuardrailPolicy, QueryRail

guard = QueryRail.from_file("examples/policy.json")  # or GuardrailPolicy.from_file(...)
text = guard.policy.to_json()  # serialise again
policy = GuardrailPolicy.from_json(text)  # JSON text or a Path
```

Unknown keys raise `ValueError`, so a typo such as `"scope_colum"` can never silently weaken a policy.
See [`examples/policy.json`](examples/policy.json) for the full shape.

The `queryrail check` command validates one query without writing any Python:

```console
$ queryrail check --policy examples/policy.json --scope tenant_id=42 \
    --sql "SELECT id FROM orders WHERE tenant_id = 42 OR 1=1 LIMIT 20" --format text
[REJECTED] scope:SCOPE_DISJUNCTION_BYPASS - Scope filter 'tenant_id' for table 'orders' cannot appear inside an OR disjunction; it must be a top-level conjunctive (AND) filter.; safety:TAUTOLOGY_DETECTED - Always-true tautology '1 = 1' detected in WHERE clause.
```

| Option                  | Description                                                                 |
| ----------------------- | --------------------------------------------------------------------------- |
| `--policy FILE`         | JSON policy file (required).                                                |
| `--sql TEXT`            | The query to check.                                                         |
| `--sql-file FILE`       | Read the query from a file; `-` (or piped stdin) reads standard input.      |
| `--scope KEY=VALUE`     | Scope entry; repeatable. Integer values are converted automatically.        |
| `--format json\|text`   | Full JSON result (default) or a one-line summary.                           |
| `--version`             | Print the version.                                                          |

Exit codes: **0** allowed, **1** rejected, **2** usage or policy error (message on stderr, no
traceback). `python -m queryrail` is equivalent.

## Using it with an LLM agent

Violations are written to be read by a model. A typical repair loop:

```python
def run_agent_query(question: str, scope: dict, max_attempts: int = 3):
    feedback = ""
    for _ in range(max_attempts):
        sql = llm_generate_sql(question, feedback)  # your model call
        result = guard.validate(sql, scope=scope)
        if result.allowed:
            return db.execute(result.sql)  # the validated / rewritten SQL
        feedback = "Your query was rejected:\n" + "\n".join(
            f"- {v.code}: {v.message}" for v in result.violations
        )
    raise PermissionError("No valid query produced")
```

Tips:

- Put the *policy* (allowed tables, columns and operations) in the system prompt, and enforce it with
  QueryRail. The prompt guides the model; QueryRail is what actually holds.
- Never include the scope value in anything the model can override. Inject it from the session.
- Log `result.to_dict()` for audit trails; it contains the per-stage report and every violation.

## Violation codes

Codes are part of the public API and stable across releases. Each `Violation` carries
`stage`, `code`, `message` and a `details` dict with structured context.

| Stage     | Codes |
| --------- | ----- |
| parser    | `COMMENTS_FORBIDDEN`, `EMPTY_SQL`, `INVALID_SQL_TYPE`, `MULTI_STATEMENT`, `PARSE_ERROR`, `SQL_TOO_LONG` |
| statement | `FORBIDDEN_STATEMENT`, `INSERT_SELECT_FORBIDDEN`, `LOCKING_CLAUSE_FORBIDDEN`, `MISSING_WHERE`, `NESTED_STATEMENT_FORBIDDEN`, `SELECT_INTO_FORBIDDEN`, `UNION_FORBIDDEN`, `UPDATE_JOIN_FORBIDDEN`, `UPSERT_FORBIDDEN` |
| table     | `NO_TABLE_REFERENCED`, `OPERATION_NOT_ALLOWED`, `UNAUTHORIZED_SCHEMA`, `UNAUTHORIZED_TABLE` |
| column    | `IMMUTABLE_COLUMN_UPDATE`, `INSERT_COLUMNS_REQUIRED`, `INSERT_VALUE_COUNT_MISMATCH`, `INVALID_UPDATE_ASSIGNMENT`, `MISSING_REQUIRED_COLUMN`, `NON_LITERAL_VALUE`, `NULL_NOT_ALLOWED`, `SCOPE_COLUMN_IMMUTABLE`, `SELECT_STAR_FORBIDDEN`, `TOO_MANY_INSERT_ROWS`, `TOO_MANY_UPDATE_ASSIGNMENTS`, `UNAUTHORIZED_COLUMN`, `UNAUTHORIZED_INSERT_COLUMN`, `UNAUTHORIZED_UPDATE_COLUMN`, `UNKNOWN_TABLE_ALIAS`, `VALUE_ABOVE_MAX`, `VALUE_BELOW_MIN`, `VALUE_NOT_IN_ALLOWLIST`, `VALUE_REGEX_MISMATCH`, `VALUE_TOO_LONG` |
| scope     | `INSERT_SCOPE_UNVERIFIABLE`, `MISSING_PRIMARY_KEY_FILTER`, `MISSING_RUNTIME_SCOPE`, `MISSING_SCOPE_FILTER`, `MISSING_SCOPE_ON_INSERT`, `SCOPE_DISJUNCTION_BYPASS`, `SCOPE_MISMATCH`, `SCOPE_MISMATCH_ON_INSERT`, `UPSERT_SCOPE_REQUIRED`, `UPSERT_SCOPE_UNENFORCEABLE` |
| safety    | `AST_COMPLEXITY_EXCEEDED`, `BLOCKED_FUNCTION`, `CTES_FORBIDDEN`, `FORBIDDEN_JOIN_TYPE`, `FUNCTION_NOT_ALLOWED`, `INVALID_LIMIT`, `JOINS_FORBIDDEN`, `LIMIT_EXCEEDED`, `MISSING_LIMIT`, `SUBQUERIES_FORBIDDEN`, `SUBQUERY_DEPTH_EXCEEDED`, `TAUTOLOGY_DETECTED`, `TOO_MANY_JOINS`, `TOO_MANY_PREDICATES` |
| engine    | `INTERNAL_ERROR`, `QUERY_TOO_COMPLEX` |

`MISSING_RUNTIME_SCOPE` means the policy requires a scope value that `validate()` was not given.

## Security model and limitations

**What QueryRail defends against.** A model (or a prompt-injected model) that produces SQL in
order to: reach tables or columns you did not expose; read or write another tenant's rows; modify
data outside the allowed operations and values; run DDL, privilege or file-system statements;
smuggle a second statement or a hiding comment; or exhaust resources with huge result sets or
deeply nested queries.

**What it does not.** Please read these before relying on it:

- **It is one layer.** Use a database role that can only do what the policy allows, enable
  row-level security where your database supports it, and set statement timeouts. If QueryRail has
  a bug, those are what stand between a bad query and your data.
- **Parser differential.** QueryRail validates sqlglot's reading of your SQL. A database that parses
  an exotic construct differently could, in theory, behave differently. Pin the `dialect` to your
  real database, execute `result.sql` (the normalised statement) and not the original, and keep
  sqlglot up to date. Anything sqlglot cannot parse is rejected.
- **The function blocklist is best-effort.** It is an extensible denylist of well-known dangerous
  functions. For a strong guarantee set `SafetyPolicy.allowed_functions` to an explicit allowlist.
- **Literal-only value checks.** Value rules apply to literals (and value-preserving casts).
  Expressions are rejected unless you opt out per column.
- **Type-strict scope comparison.** `tenant_id = 1` and `tenant_id = '1'` are different values to
  QueryRail, even if your database coerces them. Pass the scope with the type you store.
- **Not a resource sandbox.** Limits on rows, joins and AST size reduce, but do not eliminate, the
  cost of a query. Use database timeouts and cost controls.
- **Semantics are out of scope.** QueryRail cannot tell whether a permitted query answers the
  user's question, or whether the data you chose to expose is sensitive.
- **MySQL upserts** (`ON DUPLICATE KEY UPDATE`) are rejected because tenant safety cannot be proven.

Report suspected bypasses privately; see [SECURITY.md](SECURITY.md).

## Compatibility

- Python 3.10, 3.11, 3.12, 3.13, 3.14 and 3.15.
- sqlglot 26.1.0 through 30.40.0 (the range exercised in the test matrix). SQL ASTs change between
  sqlglot releases; QueryRail's CI runs against both the newest and the oldest supported version.
  On sqlglot older than 30.30, `INSERT INTO t AS alias (...)` is mis-parsed upstream, so QueryRail
  rejects that form (it fails closed).
- Dialects: anything sqlglot supports. PostgreSQL, MySQL and SQLite are covered by dedicated tests.

## Development

```bash
git clone <repository-url> && cd queryrail
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                       # tests (warnings are errors)
pytest --cov                 # with coverage
ruff check . && ruff format --check .
mypy                         # strict type-check
python -m build && twine check --strict dist/*
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, [CHANGELOG.md](CHANGELOG.md) for release
notes and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

MIT. See [LICENSE](LICENSE).
