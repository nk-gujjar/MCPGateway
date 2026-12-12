"""mcpgw inspect package: pure definition, argument, and result inspectors."""

from mcpgw.inspect.definition import (
    MAX_DESCRIPTION_CHARS,
    MAX_SCHEMA_TOTAL_CHARS,
    inspect_definition,
    max_severity,
)
from mcpgw.inspect.models import Finding, Severity, severity_gte, severity_rank

__all__ = [
    "Finding",
    "MAX_DESCRIPTION_CHARS",
    "MAX_SCHEMA_TOTAL_CHARS",
    "Severity",
    "inspect_definition",
    "max_severity",
    "severity_gte",
    "severity_rank",
]
