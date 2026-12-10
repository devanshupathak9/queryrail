"""Policy, configuration and structured result models for QueryRail.

Everything in this module is plain data: dataclasses that can be built in code or
loaded from JSON / dictionaries (see :meth:`GuardrailPolicy.from_dict`) and dumped
back out with ``to_dict()``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Literal

from sqlglot.dialects.dialect import Dialect

AllowedOperation = Literal["SELECT", "INSERT", "UPDATE"]
ScopeMode = Literal["strict", "enforce"]
ResultAction = Literal["allow", "rewrite", "reject"]

VALID_OPERATIONS: frozenset[str] = frozenset({"SELECT", "INSERT", "UPDATE"})
VALID_SCOPE_MODES: tuple[str, ...] = ("strict", "enforce")

#: Functions that read files, sleep, shell out, open network connections, take
#: locks or otherwise act outside the query's own data. Blocked unless a policy
#: supplies its own ``blocked_functions``.
DEFAULT_BLOCKED_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Time-based / resource exhaustion
        "PG_SLEEP",
        "PG_SLEEP_FOR",
        "PG_SLEEP_UNTIL",
        "SLEEP",
        "BENCHMARK",
        "WAITFOR",
        "DBMS_LOCK",
        "GENERATE_SERIES",
        "RANDOMBLOB",
        "ZEROBLOB",
        # Command execution
        "XP_CMDSHELL",
        "SP_EXECUTESQL",
        "EVAL",
        "EXEC",
        "SYSTEM",
        "SYS_EVAL",
        "SYS_EXEC",
        "PG_EXECUTE_SERVER_PROGRAM",
        # File access
        "LOAD_FILE",
        "LOAD_EXTENSION",
        "INTO_OUTFILE",
        "INTO_DUMPFILE",
        "READFILE",
        "WRITEFILE",
        "LO_IMPORT",
        "LO_EXPORT",
        "LO_FROM_BYTEA",
        "LO_PUT",
        "LO_CREAT",
        "LO_CREATE",
        "LO_UNLINK",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_LS_LOGDIR",
        "PG_LS_WALDIR",
        "PG_STAT_FILE",
        "UTL_FILE",
        # Network / cross-database access
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
        "OPENROWSET",
        "OPENQUERY",
        "OPENDATASOURCE",
        "UTL_HTTP",
        "INET_CLIENT_ADDR",
        # Session / server control and locks
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_RELOAD_CONF",
        "SET_CONFIG",
        "PG_ADVISORY_LOCK",
        "PG_ADVISORY_XACT_LOCK",
        "PG_TRY_ADVISORY_LOCK",
        "GET_LOCK",
        # Misc. data exfiltration helpers
        "QUERY_TO_XML",
        "TABLE_TO_XML",
        "DATABASE_TO_XML",
    }
)


def _normalize_col_set(cols: Iterable[str]) -> frozenset[str]:
    return frozenset(c.strip().lower() for c in cols if c and c.strip())


def _is_existing_file(path: str) -> bool:
    try:
        return Path(path).is_file()
    except (OSError, ValueError):
        return False


def _reject_unknown_keys(data: dict[str, Any], allowed: Iterable[str], context: str) -> None:
    """Raise if a policy mapping contains keys we do not understand (usually typos)."""
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ValueError(f"Unknown {context} option(s): {unknown}. Check for typos.")


@dataclass(slots=True)
class ColumnRule:
    """Constraints on the *values* written to a column by ``INSERT`` / ``UPDATE``.

    Value constraints (``allowed_values``, ``min_value``, ``max_value``,
    ``max_length``, ``regex``) can only be checked against literals. A written
    value that is not a literal (``SET status = other_column``,
    ``SET status = CASE ... END``, ``SET total = total * 1000``) cannot be
    verified, so it is rejected with ``NON_LITERAL_VALUE`` unless
    ``allow_non_literal=True``.

    Attributes:
        allowed_values: Exhaustive set of permitted literal values (stored as a ``frozenset``).
        min_value / max_value: Inclusive numeric bounds.
        max_length: Maximum string length.
        regex: Pattern the whole string value must match (``re.fullmatch``).
        disallow_null: Reject ``NULL``.
        immutable: Column can never be changed by ``UPDATE`` (it may still be
            supplied on ``INSERT`` if it is in ``insert_columns``).
        allow_non_literal: Skip the value checks for non-literal expressions
            instead of rejecting them. Weakens the rule; use with care.
    """

    allowed_values: Collection[Any] | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    max_length: int | None = None
    regex: str | None = None
    disallow_null: bool = False
    immutable: bool = False
    allow_non_literal: bool = False

    def __post_init__(self) -> None:
        if self.allowed_values is not None and not isinstance(self.allowed_values, frozenset):
            self.allowed_values = frozenset(self.allowed_values)
        if self.min_value is not None and self.max_value is not None and self.min_value > self.max_value:
            raise ValueError(
                f"ColumnRule min_value ({self.min_value}) is greater than max_value ({self.max_value})."
            )
        if self.max_length is not None and self.max_length < 0:
            raise ValueError("ColumnRule max_length must be >= 0.")
        if self.regex is not None:
            try:
                re.compile(self.regex)
            except re.error as exc:
                raise ValueError(f"ColumnRule regex {self.regex!r} is invalid: {exc}") from exc

    @property
    def constrains_value(self) -> bool:
        """True if the rule restricts which values may be written (i.e. needs a literal to verify)."""
        return (
            self.allowed_values is not None
            or self.min_value is not None
            or self.max_value is not None
            or self.max_length is not None
            or self.regex is not None
            or self.disallow_null
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ColumnRule:
        _reject_unknown_keys(data, (f.name for f in fields(cls)), "ColumnRule")
        allowed = data.get("allowed_values")
        return cls(
            allowed_values=frozenset(allowed) if allowed is not None else None,
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            max_length=data.get("max_length"),
            regex=data.get("regex"),
            disallow_null=bool(data.get("disallow_null", False)),
            immutable=bool(data.get("immutable", False)),
            allow_non_literal=bool(data.get("allow_non_literal", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_values": (
                sorted(self.allowed_values, key=str) if self.allowed_values is not None else None
            ),
            "min_value": self.min_value,
            "max_value": self.max_value,
            "max_length": self.max_length,
            "regex": self.regex,
            "disallow_null": self.disallow_null,
            "immutable": self.immutable,
            "allow_non_literal": self.allow_non_literal,
        }


@dataclass(slots=True)
class TablePolicy:
    """Access rules for one table: permitted operations, column allowlists and write limits.

    Attributes:
        name: Table name (case-insensitive, unqualified).
        operations: Subset of ``{"SELECT", "INSERT", "UPDATE"}``.
        read_columns: Columns that may be selected or used in filters.
        insert_columns / update_columns: Columns that may be written.
        required_insert_columns: Columns every ``INSERT`` must provide.
        primary_key: Primary-key column name (used by ``require_primary_key_on_update``).
        require_primary_key_on_update: ``UPDATE`` must filter on the primary key with a literal.
        scope_column: Per-table override of the policy-wide scope column.
        require_scope: Set ``False`` for global lookup tables that carry no tenant column.
        allow_select_star: Permit ``SELECT *`` / ``RETURNING *`` on this table.
        max_insert_rows: Maximum rows in a single multi-row ``INSERT``.
        max_update_assignments: Maximum ``SET`` assignments in a single ``UPDATE``.
        column_rules: Per-column :class:`ColumnRule` value constraints.
    """

    name: str
    operations: frozenset[str] = frozenset({"SELECT"})
    read_columns: frozenset[str] = field(default_factory=frozenset)
    insert_columns: frozenset[str] = field(default_factory=frozenset)
    update_columns: frozenset[str] = field(default_factory=frozenset)
    required_insert_columns: frozenset[str] = field(default_factory=frozenset)
    primary_key: str | None = "id"
    require_primary_key_on_update: bool = False
    scope_column: str | None = None
    require_scope: bool = True
    allow_select_star: bool = False
    max_insert_rows: int = 10
    max_update_assignments: int = 10
    column_rules: dict[str, ColumnRule] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.name = self.name.strip().lower()
        if not self.name:
            raise ValueError("TablePolicy name must not be empty.")
        normalized_ops = frozenset(op.strip().upper() for op in self.operations)
        invalid_ops = normalized_ops - VALID_OPERATIONS
        if invalid_ops:
            raise ValueError(
                f"Table '{self.name}' has unsupported operations {sorted(invalid_ops)}. "
                f"Allowed operations are {sorted(VALID_OPERATIONS)}."
            )
        self.operations = normalized_ops
        self.read_columns = _normalize_col_set(self.read_columns)
        self.insert_columns = _normalize_col_set(self.insert_columns)
        self.update_columns = _normalize_col_set(self.update_columns)
        self.required_insert_columns = _normalize_col_set(self.required_insert_columns)
        if self.primary_key is not None:
            self.primary_key = self.primary_key.strip().lower()
        if self.scope_column is not None:
            self.scope_column = self.scope_column.strip().lower()
        if self.max_insert_rows < 1 or self.max_update_assignments < 1:
            raise ValueError(f"Table '{self.name}': max_insert_rows and max_update_assignments must be >= 1.")
        self.column_rules = {k.strip().lower(): v for k, v in self.column_rules.items()}

    def allows_operation(self, operation: str) -> bool:
        """Return True if ``operation`` (``SELECT`` / ``INSERT`` / ``UPDATE``) is permitted."""
        return operation.upper() in self.operations

    def allowed_columns_for(self, operation: str) -> frozenset[str]:
        """Return the column allowlist that applies to ``operation``."""
        op = operation.upper()
        if op == "SELECT":
            return self.read_columns
        if op == "INSERT":
            return self.insert_columns
        if op == "UPDATE":
            return self.update_columns
        return frozenset()

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> TablePolicy:
        _reject_unknown_keys(data, (f.name for f in fields(cls)), f"table '{name}'")
        raw_rules = data.get("column_rules", {})
        rules = {
            col: (rule if isinstance(rule, ColumnRule) else ColumnRule.from_dict(rule))
            for col, rule in raw_rules.items()
        }
        return cls(
            name=name,
            operations=frozenset(data.get("operations", ["SELECT"])),
            read_columns=frozenset(data.get("read_columns", [])),
            insert_columns=frozenset(data.get("insert_columns", [])),
            update_columns=frozenset(data.get("update_columns", [])),
            required_insert_columns=frozenset(data.get("required_insert_columns", [])),
            primary_key=data.get("primary_key", "id"),
            require_primary_key_on_update=bool(data.get("require_primary_key_on_update", False)),
            scope_column=data.get("scope_column"),
            require_scope=bool(data.get("require_scope", True)),
            allow_select_star=bool(data.get("allow_select_star", False)),
            max_insert_rows=int(data.get("max_insert_rows", 10)),
            max_update_assignments=int(data.get("max_update_assignments", 10)),
            column_rules=rules,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "operations": sorted(self.operations),
            "read_columns": sorted(self.read_columns),
            "insert_columns": sorted(self.insert_columns),
            "update_columns": sorted(self.update_columns),
            "required_insert_columns": sorted(self.required_insert_columns),
            "primary_key": self.primary_key,
            "require_primary_key_on_update": self.require_primary_key_on_update,
            "scope_column": self.scope_column,
            "require_scope": self.require_scope,
            "allow_select_star": self.allow_select_star,
            "max_insert_rows": self.max_insert_rows,
            "max_update_assignments": self.max_update_assignments,
            "column_rules": {k: v.to_dict() for k, v in sorted(self.column_rules.items())},
        }


@dataclass(slots=True)
class SafetyPolicy:
    """Structural, function and complexity limits applied to every query (stage 6).

    Attributes:
        allow_joins / max_joins / allowed_join_types: Join controls. Join types are
            normalised to e.g. ``"INNER"``, ``"LEFT"``, ``"CROSS"``, ``"NATURAL"``;
            ``"OUTER"`` is dropped, so ``LEFT OUTER JOIN`` is ``"LEFT"``.
        allow_subqueries / max_subquery_depth: Nested ``SELECT`` controls.
        allow_ctes: Permit ``WITH`` clauses (data-modifying CTEs are never allowed).
        allow_unions: Permit ``UNION`` / ``INTERSECT`` / ``EXCEPT``.
        allow_comments: Permit SQL comments (a common prompt-injection vector).
        allow_select_star: Permit ``SELECT *`` for every table.
        allow_insert_select: Permit ``INSERT ... SELECT``.
        allow_upsert: Permit ``ON CONFLICT`` / ``ON DUPLICATE KEY`` upserts.
        allow_locking_clauses: Permit ``FOR UPDATE`` / ``FOR SHARE``.
        allowed_functions: If set, *only* these functions may be called.
        blocked_functions: Functions that are always rejected.
        block_tautologies: Reject always-true predicates such as ``1 = 1``.
        require_limit: ``SELECT`` queries must carry a ``LIMIT``.
        max_limit: Largest permitted ``LIMIT`` (``None`` = unbounded).
        auto_limit: Instead of rejecting a missing / oversized ``LIMIT``, rewrite it to ``max_limit``.
        max_ast_nodes / max_where_predicates / max_sql_length: Complexity budgets
            (``max_sql_length`` is checked before parsing; ``None`` disables it).
    """

    allow_joins: bool = False
    max_joins: int = 2
    allowed_join_types: frozenset[str] = frozenset({"INNER", "LEFT", ""})
    allow_subqueries: bool = False
    max_subquery_depth: int = 1
    allow_ctes: bool = False
    allow_unions: bool = False
    allow_comments: bool = False
    allow_select_star: bool = False
    allow_insert_select: bool = False
    allow_upsert: bool = False
    allow_locking_clauses: bool = False
    allowed_functions: frozenset[str] | None = None
    blocked_functions: frozenset[str] = DEFAULT_BLOCKED_FUNCTIONS
    block_tautologies: bool = True
    require_limit: bool = False
    max_limit: int | None = 500
    auto_limit: bool = False
    max_ast_nodes: int = 300
    max_where_predicates: int = 15
    max_sql_length: int | None = 20_000

    def __post_init__(self) -> None:
        self.allowed_join_types = frozenset(j.strip().upper() for j in self.allowed_join_types)
        if self.allowed_functions is not None:
            self.allowed_functions = frozenset(f.strip().upper() for f in self.allowed_functions)
        self.blocked_functions = frozenset(f.strip().upper() for f in self.blocked_functions)
        if self.max_limit is not None and self.max_limit < 1:
            raise ValueError("SafetyPolicy max_limit must be a positive integer or None.")
        if self.max_sql_length is not None and self.max_sql_length < 1:
            raise ValueError("SafetyPolicy max_sql_length must be a positive integer or None.")
        for name in ("max_joins", "max_subquery_depth", "max_ast_nodes", "max_where_predicates"):
            if getattr(self, name) < 0:
                raise ValueError(f"SafetyPolicy {name} must be >= 0.")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SafetyPolicy:
        _reject_unknown_keys(data, (f.name for f in fields(cls)), "safety")
        allowed_funcs = data.get("allowed_functions")
        blocked_funcs = data.get("blocked_functions")
        return cls(
            allow_joins=bool(data.get("allow_joins", False)),
            max_joins=int(data.get("max_joins", 2)),
            allowed_join_types=frozenset(data.get("allowed_join_types", ["INNER", "LEFT", ""])),
            allow_subqueries=bool(data.get("allow_subqueries", False)),
            max_subquery_depth=int(data.get("max_subquery_depth", 1)),
            allow_ctes=bool(data.get("allow_ctes", False)),
            allow_unions=bool(data.get("allow_unions", False)),
            allow_comments=bool(data.get("allow_comments", False)),
            allow_select_star=bool(data.get("allow_select_star", False)),
            allow_insert_select=bool(data.get("allow_insert_select", False)),
            allow_upsert=bool(data.get("allow_upsert", False)),
            allow_locking_clauses=bool(data.get("allow_locking_clauses", False)),
            allowed_functions=frozenset(allowed_funcs) if allowed_funcs is not None else None,
            blocked_functions=(
                frozenset(blocked_funcs) if blocked_funcs is not None else DEFAULT_BLOCKED_FUNCTIONS
            ),
            block_tautologies=bool(data.get("block_tautologies", True)),
            require_limit=bool(data.get("require_limit", False)),
            max_limit=data.get("max_limit", 500),
            auto_limit=bool(data.get("auto_limit", False)),
            max_ast_nodes=int(data.get("max_ast_nodes", 300)),
            max_where_predicates=int(data.get("max_where_predicates", 15)),
            max_sql_length=data.get("max_sql_length", 20_000),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow_joins": self.allow_joins,
            "max_joins": self.max_joins,
            "allowed_join_types": sorted(self.allowed_join_types),
            "allow_subqueries": self.allow_subqueries,
            "max_subquery_depth": self.max_subquery_depth,
            "allow_ctes": self.allow_ctes,
            "allow_unions": self.allow_unions,
            "allow_comments": self.allow_comments,
            "allow_select_star": self.allow_select_star,
            "allow_insert_select": self.allow_insert_select,
            "allow_upsert": self.allow_upsert,
            "allow_locking_clauses": self.allow_locking_clauses,
            "allowed_functions": (
                sorted(self.allowed_functions) if self.allowed_functions is not None else None
            ),
            "blocked_functions": sorted(self.blocked_functions),
            "block_tautologies": self.block_tautologies,
            "require_limit": self.require_limit,
            "max_limit": self.max_limit,
            "auto_limit": self.auto_limit,
            "max_ast_nodes": self.max_ast_nodes,
            "max_where_predicates": self.max_where_predicates,
            "max_sql_length": self.max_sql_length,
        }


@dataclass(slots=True)
class GuardrailPolicy:
    """Top-level declarative policy passed to :class:`queryrail.QueryRail`.

    Attributes:
        tables: Table allowlist (``name -> TablePolicy``). Anything else is rejected.
        dialect: Any `sqlglot dialect <https://sqlglot.com>`_ name (``postgres``, ``mysql``, ...).
        scope_column: Default tenant / owner column required on every scoped table.
        scope_mode: ``"strict"`` rejects queries lacking the scope filter;
            ``"enforce"`` rewrites them to add it.
        auto_inject_scope_on_insert: Add the scope column to ``INSERT`` statements that omit it.
        fail_fast: Stop at the first failing stage instead of collecting violations from all stages.
        safety: Structural / complexity limits, see :class:`SafetyPolicy`.
        allowed_schemas: Schema qualifiers that may prefix table names (e.g. ``{"public"}``).
            Unqualified names are always fine. Qualified names with any other schema, or
            catalog-qualified names, are rejected so ``other_schema.orders`` cannot
            masquerade as the allowlisted ``orders``.
    """

    tables: dict[str, TablePolicy]
    dialect: str = "postgres"
    scope_column: str | None = "tenant_id"
    scope_mode: ScopeMode = "strict"
    auto_inject_scope_on_insert: bool = False
    fail_fast: bool = False
    safety: SafetyPolicy = field(default_factory=SafetyPolicy)
    allowed_schemas: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        normalized: dict[str, TablePolicy] = {}
        for key, policy in self.tables.items():
            table_name = key.strip().lower()
            if policy.name != table_name:
                policy.name = table_name
            normalized[table_name] = policy
        self.tables = normalized
        if self.scope_column is not None:
            self.scope_column = self.scope_column.strip().lower()
        if self.scope_mode not in VALID_SCOPE_MODES:
            raise ValueError(f"Unsupported scope_mode '{self.scope_mode}'. Use 'strict' or 'enforce'.")
        self.allowed_schemas = _normalize_col_set(self.allowed_schemas)
        try:
            Dialect.get_or_raise(self.dialect)
        except ValueError as exc:
            raise ValueError(f"Unsupported SQL dialect '{self.dialect}': {exc}") from exc

    def resolve_scope_column(self, table_name: str) -> str | None:
        """Return the scope column enforced for ``table_name`` (``None`` if it is unscoped)."""
        table_policy = self.tables.get(table_name.lower())
        if table_policy is None:
            return self.scope_column
        if not table_policy.require_scope:
            return None
        return table_policy.scope_column or self.scope_column

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardrailPolicy:
        _reject_unknown_keys(data, (f.name for f in fields(cls)), "policy")
        raw_tables = data.get("tables", {})
        tables: dict[str, TablePolicy] = {}
        for name, cfg in raw_tables.items():
            tables[name.strip().lower()] = (
                cfg if isinstance(cfg, TablePolicy) else TablePolicy.from_dict(name, cfg)
            )
        raw_safety = data.get("safety", {})
        safety = raw_safety if isinstance(raw_safety, SafetyPolicy) else SafetyPolicy.from_dict(raw_safety)
        return cls(
            tables=tables,
            dialect=data.get("dialect", "postgres"),
            scope_column=data.get("scope_column", "tenant_id"),
            scope_mode=data.get("scope_mode", "strict"),
            auto_inject_scope_on_insert=bool(data.get("auto_inject_scope_on_insert", False)),
            fail_fast=bool(data.get("fail_fast", False)),
            safety=safety,
            allowed_schemas=frozenset(data.get("allowed_schemas", [])),
        )

    @classmethod
    def from_json(cls, source: str | Path) -> GuardrailPolicy:
        """Build a policy from JSON text, or from a file when given a :class:`~pathlib.Path`.

        A string is treated as JSON text unless it does not look like JSON and names
        an existing file, in which case that file is read. Prefer :meth:`from_file`
        when you have a path.
        """
        if isinstance(source, Path):
            return cls.from_file(source)
        if not source.lstrip().startswith(("{", "[")) and _is_existing_file(source):
            return cls.from_file(source)
        return cls.from_dict(json.loads(source))

    @classmethod
    def from_file(cls, path: str | Path) -> GuardrailPolicy:
        """Load a policy from a JSON file."""
        raw = Path(path).read_text(encoding="utf-8")
        return cls.from_dict(json.loads(raw))

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialect": self.dialect,
            "scope_column": self.scope_column,
            "scope_mode": self.scope_mode,
            "auto_inject_scope_on_insert": self.auto_inject_scope_on_insert,
            "fail_fast": self.fail_fast,
            "allowed_schemas": sorted(self.allowed_schemas),
            "tables": {k: v.to_dict() for k, v in sorted(self.tables.items())},
            "safety": self.safety.to_dict(),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialise the policy to JSON text (round-trips through :meth:`from_json`)."""
        return json.dumps(self.to_dict(), indent=indent)


@dataclass(slots=True)
class Violation:
    """A single guardrail rule failure.

    Attributes:
        stage: Pipeline stage that raised it (``parser``, ``statement``, ``table``,
            ``column``, ``scope`` or ``safety``).
        code: Stable machine-readable identifier, e.g. ``MISSING_SCOPE_FILTER``.
        message: Human-readable explanation.
        details: Structured context (table, column, value, ...).
    """

    stage: str
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "code": self.code,
            "message": self.message,
            "details": self.details,
        }


@dataclass(slots=True)
class StageReport:
    """Execution summary for one validation stage in the pipeline."""

    stage: str
    passed: bool
    duration_ms: float
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "passed": self.passed,
            "duration_ms": round(self.duration_ms, 3),
            "notes": self.notes,
        }


@dataclass(slots=True)
class GuardrailResult:
    """Outcome of :meth:`queryrail.QueryRail.validate`.

    Execute ``result.sql`` (never ``original_sql``) when ``result.allowed`` is true:
    it is the normalised, possibly rewritten statement that was actually validated.
    """

    allowed: bool
    action: ResultAction
    operation: str | None
    original_sql: str
    sql: str | None
    violations: list[Violation] = field(default_factory=list)
    stages: list[StageReport] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def codes(self) -> list[str]:
        """Violation codes in the order they were raised."""
        return [v.code for v in self.violations]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "operation": self.operation,
            "original_sql": self.original_sql,
            "sql": self.sql,
            "violations": [v.to_dict() for v in self.violations],
            "stages": [s.to_dict() for s in self.stages],
            "metadata": self.metadata,
        }

    def summary(self) -> str:
        """One-line human-readable summary."""
        if self.allowed:
            return f"[{self.action.upper()}] {self.operation}: {self.sql}"
        reasons = "; ".join(f"{v.stage}:{v.code} - {v.message}" for v in self.violations)
        return f"[REJECTED] {reasons}"
