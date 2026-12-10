"""QueryRail: AST-based guardrails for LLM-generated (Text-to-SQL) queries.

Validate SQL produced by a model against a declarative policy (table / column
allowlists, per-table SELECT / INSERT / UPDATE permissions, mandatory tenant
scoping, write-value constraints and complexity budgets) before it reaches your
database.
"""

from queryrail.engine import QueryRail, SQLGuardrail
from queryrail.models import (
    DEFAULT_BLOCKED_FUNCTIONS,
    ColumnRule,
    GuardrailPolicy,
    GuardrailResult,
    SafetyPolicy,
    StageReport,
    TablePolicy,
    Violation,
)
from queryrail.presets import scoped_crud_policy, strict_read_only_policy

__all__ = [
    "DEFAULT_BLOCKED_FUNCTIONS",
    "ColumnRule",
    "GuardrailPolicy",
    "GuardrailResult",
    "QueryRail",
    "SQLGuardrail",
    "SafetyPolicy",
    "StageReport",
    "TablePolicy",
    "Violation",
    "scoped_crud_policy",
    "strict_read_only_policy",
]

__version__ = "0.1.0"
