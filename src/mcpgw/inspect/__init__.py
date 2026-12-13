"""mcpgw inspect package: pure definition, argument, and result inspectors."""

from mcpgw.inspect.arguments import (
    DEFAULT_MAX_ARG_CHARS,
    DEFAULT_MAX_ARG_DEPTH,
    inspect_arguments,
)
from mcpgw.inspect.definition import (
    MAX_DESCRIPTION_CHARS,
    MAX_SCHEMA_TOTAL_CHARS,
    inspect_definition,
    max_severity,
)
from mcpgw.inspect.models import Finding, Severity, severity_gte, severity_rank
from mcpgw.inspect.results import (
    DEFAULT_MAX_RESULT_CHARS,
    ResultAction,
    ResultInspection,
    apply_result_inspection,
    inspect_result_texts,
    normalize_result_action,
)

__all__ = [
    "DEFAULT_MAX_ARG_CHARS",
    "DEFAULT_MAX_ARG_DEPTH",
    "DEFAULT_MAX_RESULT_CHARS",
    "Finding",
    "MAX_DESCRIPTION_CHARS",
    "MAX_SCHEMA_TOTAL_CHARS",
    "ResultAction",
    "ResultInspection",
    "Severity",
    "apply_result_inspection",
    "inspect_arguments",
    "inspect_definition",
    "inspect_result_texts",
    "max_severity",
    "normalize_result_action",
    "severity_gte",
    "severity_rank",
]
