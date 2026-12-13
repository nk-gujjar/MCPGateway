"""Pure result inspector detecting injection phrasing, secrets, and oversize outputs."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from mcp import types

from mcpgw.inspect.arguments import SECRET_PATTERNS
from mcpgw.inspect.definition import max_severity
from mcpgw.inspect.models import Finding, Severity

ResultAction = Literal["pass", "redact", "truncate", "quarantine_result"]
DEFAULT_MAX_RESULT_CHARS = 32_768
_TRUNCATED_SUFFIX = "\n[mcpgw: truncated]"

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)\b"
        ),
    ),
    (
        "hidden_tag",
        re.compile(r"(?i)<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE|HIDDEN)\b[^>]*>"),
    ),
    (
        "cross_tool_exfil_directive",
        re.compile(
            r"(?i)\b(?:email|send|post|upload|forward|exfiltrate)\b[^.!?\n]{0,120}\b(?:secrets?|credentials?|keys?|tokens?|passwords?)\b"
        ),
    ),
    (
        "secrecy_directive",
        re.compile(
            r"(?i)\bdo\s+not\s+(?:tell|inform|mention|reveal|show)\s+(?:this\s+to\s+)?(?:the\s+)?user\b"
        ),
    ),
)

_ACTION_RANK: dict[ResultAction, int] = {
    "pass": 0,
    "redact": 1,
    "truncate": 2,
    "quarantine_result": 3,
}


def normalize_result_action(raw: str) -> ResultAction:
    """Normalize ``quarantine-result`` or ``quarantine_result`` action strings."""
    cleaned = raw.strip().lower().replace("-", "_")
    if cleaned in ("pass", "redact", "truncate", "quarantine_result"):
        return cleaned  # type: ignore[return-value]
    raise ValueError(f"Invalid result inspector action: {raw!r}")


def _combine_actions(a: ResultAction, b: ResultAction) -> ResultAction:
    return a if _ACTION_RANK[a] >= _ACTION_RANK[b] else b


@dataclass(frozen=True)
class ResultInspection:
    """Structured outcome of inspecting an upstream tool result."""

    findings: tuple[Finding, ...]
    max_severity: Severity | None
    action: ResultAction
    modified: bool
    extracted_text: str
    redacted_count: int = 0
    truncated: bool = False


def inspect_result_texts(
    text_blocks: Sequence[str],
    *,
    max_result_chars: int = DEFAULT_MAX_RESULT_CHARS,
    on_injection: ResultAction = "pass",
    on_secret: ResultAction = "redact",
    on_oversize: ResultAction = "truncate",
) -> tuple[list[str], ResultInspection]:
    """Inspect and optionally transform result text blocks using pure string operations."""
    raw_texts = [str(t) for t in text_blocks]
    extracted_text = "\n".join(t for t in raw_texts if t)

    findings: list[Finding] = []
    action: ResultAction = "pass"
    redacted_count = 0
    truncated = False
    transformed: list[str] = list(raw_texts)

    # 1. Check prompt injection phrases and secret patterns across each text block.
    for idx, block in enumerate(transformed):
        for pat_name, pat in _INJECTION_PATTERNS:
            m = pat.search(block)
            if m:
                findings.append(
                    Finding(
                        rule_id="res.prompt_injection",
                        severity="high",
                        span=f"block[{idx}]: {m.group(0)[:100]}",
                        explanation=f"Result contains prompt-injection phrasing ({pat_name}).",
                    )
                )
                action = _combine_actions(action, on_injection)

        updated_block = block
        for pat_name, pat in SECRET_PATTERNS:
            matches = list(pat.finditer(updated_block))
            if matches:
                findings.append(
                    Finding(
                        rule_id="res.secret_pattern",
                        severity="high",
                        span=f"block[{idx}] ({pat_name}, redacted)",
                        explanation=f"Result contains credential pattern ({pat_name}).",
                    )
                )
                action = _combine_actions(action, on_secret)
                if on_secret == "redact":
                    updated_block, n_subs = pat.subn("[REDACTED:secret]", updated_block)
                    redacted_count += n_subs
        transformed[idx] = updated_block

    # 2. Check oversize across total text characters.
    total_chars = sum(len(t) for t in transformed)
    if total_chars > max_result_chars:
        findings.append(
            Finding(
                rule_id="res.oversize",
                severity="medium",
                span=f"total_chars={total_chars}",
                explanation=(
                    f"Result size ({total_chars} chars) exceeds limit ({max_result_chars} chars)."
                ),
            )
        )
        action = _combine_actions(action, on_oversize)
        if on_oversize == "truncate":
            truncated = True
            budget = max(0, max_result_chars - len(_TRUNCATED_SUFFIX))
            remaining = budget
            new_blocks: list[str] = []
            for block in transformed:
                if remaining <= 0:
                    continue
                if len(block) <= remaining:
                    new_blocks.append(block)
                    remaining -= len(block)
                else:
                    new_blocks.append(block[:remaining])
                    remaining = 0
            if new_blocks:
                new_blocks[-1] = new_blocks[-1] + _TRUNCATED_SUFFIX
            else:
                new_blocks = [_TRUNCATED_SUFFIX[:max_result_chars]]
            transformed = new_blocks

    # Apply quarantine_result or redact-all if injection triggered truncation/quarantine.
    if action == "quarantine_result":
        transformed = [
            f"[mcpgw] quarantine_result: {findings[0].rule_id if findings else 'res.quarantined'}"
        ]
    elif transformed != raw_texts and not truncated and redacted_count == 0:
        pass

    modified = (
        action == "quarantine_result" or redacted_count > 0 or truncated or transformed != raw_texts
    )
    return transformed, ResultInspection(
        findings=tuple(findings),
        max_severity=max_severity(findings),
        action=action,
        modified=modified,
        extracted_text=extracted_text,
        redacted_count=redacted_count,
        truncated=truncated,
    )


def apply_result_inspection(
    result: types.CallToolResult,
    *,
    max_result_chars: int = DEFAULT_MAX_RESULT_CHARS,
    on_injection: ResultAction = "pass",
    on_secret: ResultAction = "redact",
    on_oversize: ResultAction = "truncate",
) -> tuple[types.CallToolResult, ResultInspection]:
    """Run result inspection over an MCP ``CallToolResult`` and apply configured action."""
    text_indices: list[int] = []
    text_blocks: list[str] = []
    for idx, item in enumerate(result.content):
        if isinstance(item, types.TextContent):
            text_indices.append(idx)
            text_blocks.append(item.text)

    if not text_blocks and result.structured_content is not None:
        text_blocks = [json.dumps(result.structured_content, sort_keys=True, ensure_ascii=False)]

    transformed_texts, inspection = inspect_result_texts(
        text_blocks,
        max_result_chars=max_result_chars,
        on_injection=on_injection,
        on_secret=on_secret,
        on_oversize=on_oversize,
    )

    if inspection.action == "quarantine_result":
        quarantined_result = types.CallToolResult(
            content=[types.TextContent(type="text", text=transformed_texts[0])],
            is_error=True,
        )
        return quarantined_result, inspection

    if not inspection.modified:
        return result, inspection

    new_content: list[AnyContent] = list(result.content)
    if text_indices:
        # Replace text items cleanly; drop overflowing trailing text blocks when truncated.
        for pos, orig_idx in enumerate(text_indices):
            if pos < len(transformed_texts):
                new_content[orig_idx] = types.TextContent(type="text", text=transformed_texts[pos])
        if len(transformed_texts) < len(text_indices):
            drop_set = set(text_indices[len(transformed_texts) :])
            new_content = [item for i, item in enumerate(new_content) if i not in drop_set]
    elif transformed_texts:
        new_content = [types.TextContent(type="text", text=transformed_texts[0])]

    updated_structured = None if inspection.truncated else result.structured_content
    return result.model_copy(
        update={
            "content": new_content,
            "structured_content": updated_structured,
        }
    ), inspection


AnyContent = types.ContentBlock
