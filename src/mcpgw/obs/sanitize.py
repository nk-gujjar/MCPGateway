"""Strict telemetry sanitization preventing secrets or raw payloads from leaking."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mcpgw.inspect.arguments import SECRET_PATTERNS

_SENSITIVE_ATTR_KEYS = frozenset(
    {
        "arguments",
        "args",
        "body",
        "content",
        "payload",
        "result",
        "raw",
        "authorization",
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "credential",
    }
)
_CANARY_RE = re.compile(r"\bCANARY-[A-Z0-9_-]+\b")
_COMBINED_SCRUB_RE = re.compile(
    "|".join(f"(?P<{name}>{pat.pattern})" for name, pat in SECRET_PATTERNS)
)


def scrub_telemetry_text(text: str) -> str:
    """Redact any credential pattern or synthetic CANARY token from a telemetry string."""
    cleaned = _COMBINED_SCRUB_RE.sub("[REDACTED]", text)
    return _CANARY_RE.sub("[REDACTED]", cleaned)


def sanitize_telemetry_value(value: Any, *, key: str = "") -> str | int | float | bool | None:
    """Convert ``value`` to a safe OpenTelemetry scalar attribute with zero secrets."""
    lowered_key = key.lower().split(".")[-1]
    if lowered_key in _SENSITIVE_ATTR_KEYS:
        return "[REDACTED]"
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return scrub_telemetry_text(value)[:512]
    if isinstance(value, list | tuple | set | frozenset):
        joined = ",".join(scrub_telemetry_text(str(item)) for item in value)
        return joined[:512]
    return scrub_telemetry_text(str(value))[:512]


def sanitize_attributes(attrs: Mapping[str, Any]) -> dict[str, str | int | float | bool]:
    """Filter and scrub an attribute mapping for OpenTelemetry and Langfuse export."""
    clean: dict[str, str | int | float | bool] = {}
    for k, v in attrs.items():
        if v is None:
            continue
        sanitized = sanitize_telemetry_value(v, key=k)
        if sanitized is not None:
            clean[k] = sanitized
    return clean
