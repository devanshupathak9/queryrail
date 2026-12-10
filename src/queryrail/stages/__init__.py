"""The six validation stages executed by :class:`queryrail.QueryRail`."""

from queryrail.stages.columns import validate_stage_columns
from queryrail.stages.parse import validate_stage_parse
from queryrail.stages.safety import validate_stage_safety
from queryrail.stages.scope import validate_stage_scope
from queryrail.stages.statement import validate_stage_statement
from queryrail.stages.tables import validate_stage_tables

__all__ = [
    "validate_stage_columns",
    "validate_stage_parse",
    "validate_stage_safety",
    "validate_stage_scope",
    "validate_stage_statement",
    "validate_stage_tables",
]
