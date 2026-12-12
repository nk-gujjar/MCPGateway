"""Data models for pure security inspection findings."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Severity = Literal["low", "medium", "high", "critical"]

_SEVERITY_ORDER: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def severity_rank(severity: Severity | str | None) -> int:
    """Return numeric rank for severity comparison (0 when None/unknown)."""
    if severity is None:
        return 0
    return _SEVERITY_ORDER.get(severity, 0)


def severity_gte(actual: Severity | str | None, threshold: Severity) -> bool:
    """Return True iff ``actual`` severity is at least ``threshold``."""
    return severity_rank(actual) >= severity_rank(threshold)


@dataclass(frozen=True)
class Finding:
    """Advisory security finding produced by a pure inspector."""

    rule_id: str
    severity: Severity
    span: str
    explanation: str
