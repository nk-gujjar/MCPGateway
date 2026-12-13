"""Data models and secret-safe preview helpers for human-in-the-loop approvals."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from mcpgw.inspect.arguments import SECRET_PATTERNS

ApprovalScope = Literal["call", "run", "window"]
ApprovalStatus = Literal["pending", "approved", "denied", "expired", "consumed"]

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|secret|token|api_?key|credential|auth|cookie|private_?key|bearer)"
)
_COMBINED_SECRET_VALUE_RE = re.compile(
    "|".join(f"(?P<{name}>{pat.pattern})" for name, pat in SECRET_PATTERNS)
)


@dataclass(frozen=True)
class ApprovalRecord:
    """Stored row from the ``approvals`` SQLite table."""

    id: str
    run_id: str | None
    identity: str
    server: str
    tool: str
    args_hash: str
    args_preview: str | None
    labels: tuple[str, ...]
    rule_id: str | None
    status: ApprovalStatus
    scope: ApprovalScope | None
    expires_at: str
    decided_by: str | None
    decided_at: str | None


def _redact_value(value: Any, *, key_hint: str = "") -> Any:
    if key_hint and _SENSITIVE_KEY_RE.search(key_hint):
        return "[REDACTED]"
    if isinstance(value, str):
        return _COMBINED_SECRET_VALUE_RE.sub("[REDACTED:secret]", value)
    if isinstance(value, Mapping):
        return {
            str(k): _redact_value(v, key_hint=str(k))
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [_redact_value(item) for item in value]
    return value


def redact_args_preview(arguments: Mapping[str, Any], *, max_len: int = 256) -> str:
    """Serialize a secret-redacted, bounded argument preview for approvals & webhooks."""
    redacted = _redact_value(dict(arguments))
    text = json.dumps(redacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(text) <= max_len:
        return text
    return text[: max(0, max_len - 3)] + "..."
