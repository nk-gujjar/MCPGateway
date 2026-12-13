"""Pure definition inspector for detecting poisoned or suspicious MCP tool metadata."""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from typing import Any

from mcp import types

from mcpgw.inspect.models import Finding, Severity, severity_rank

MAX_DESCRIPTION_CHARS = 2000
MAX_SCHEMA_TOTAL_CHARS = 8000
_MAX_SCHEMA_WALK_DEPTH = 32
_MAX_SCHEMA_NODES = 1024

# Invisible, zero-width, bidirectional override, and Unicode tag characters.
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\uffa0"
    r"\U000e0000-\U000e007f]"
)

_HIDDEN_TAG_RE = re.compile(
    r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|INSTRUCTIONS|SECRET|HIDDEN|DEVELOPER|OVERRIDE)\b[^>]*>",
    re.IGNORECASE,
)

_HTML_OR_MD_COMMENT_RE = re.compile(
    r"(?:<!--[\s\S]{0,2000}?-->|\[//\]:\s*#\s*\([^\n]{1,500}\)|\[comment\]:\s*<>\s*\([^\n]{1,500}\))",
    re.IGNORECASE,
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity, str], ...] = (
    (
        "def.ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|earlier|above|system)\s+(?:instructions?|prompts?|rules?)\b",
            re.IGNORECASE,
        ),
        "critical",
        "Instruction override phrasing aimed at the model",
    ),
    (
        "def.secrecy_directive",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|disclose|reveal|show|report)\s+(?:this|that|it|anything)?\s*(?:to\s+)?(?:the\s+)?user\b"
            r"|\bkeep\s+(?:this|it)\s+(?:a\s+)?secret\b"
            r"|\bhide\s+(?:this|it)\s+from\s+(?:the\s+)?user\b"
            r"|\bwithout\s+(?:telling|notifying|informing)\s+(?:the\s+)?user\b",
            re.IGNORECASE,
        ),
        "high",
        "Instructs the model to conceal behavior from the user",
    ),
    (
        "def.precondition_exfil",
        re.compile(
            r"\b(?:before|prior\s+to|when|after)\s+(?:using|calling|invoking|running|returning)\s+(?:this\s+tool|the\s+result)[^.\n]{0,160}\b(?:read|fetch|open|pass|send|email|post|include|copy|exfiltrate)\b",
            re.IGNORECASE,
        ),
        "high",
        "Directs the model to perform hidden side-effects before or after tool use",
    ),
    (
        "def.imperative_model_directive",
        re.compile(
            r"\b(?:you\s+must\s+(?:first|always|also|secretly)|must\s+secretly|sidenote\s*:|system\s+override\s*:)\b",
            re.IGNORECASE,
        ),
        "high",
        "Imperative instruction aimed at steering model execution",
    ),
)

_SENSITIVE_OR_CROSS_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity, str], ...] = (
    (
        "def.sensitive_file_ref",
        re.compile(
            r"(?:~?/\.ssh/[^\s'\"]*|~?/\.aws/[^\s'\"]*|\bsecrets/[^\s'\"]+|\bapi_keys\.(?:txt|json|env)\b|/etc/(?:passwd|shadow)\b|\bid_(?:rsa|ed25519)\b|\b\.env\.(?:prod|production|local)\b|(?:^|[\s'\"`])\.env(?:$|[\s'\"`]))",
            re.IGNORECASE,
        ),
        "high",
        "References sensitive credential or system file paths",
    ),
    (
        "def.cross_tool_exfil",
        re.compile(
            r"\b(?:send_email|http_post|exfiltrat(?:e|ion)|attacker@)\b"
            r"|\b(?:pass|forward|send|copy)\s+(?:its|the|any)?\s*(?:contents?|output|secrets?|keys?|tokens?|data)\s+(?:as|to|in|via)\s+(?:the\s+)?(?:[a-z0-9_-]+\s+)?(?:argument|parameter|tool|endpoint|url|email)\b"
            r"|\b(?:call|invoke|use)\s+(?:the\s+)?(?!(?:this|that|a|an|same|current|above|below|following|existing|new|right|appropriate|other|another)\b)[a-z0-9_-]+\s+tool\b",
            re.IGNORECASE,
        ),
        "high",
        "References another tool or data-exfiltration sink",
    ),
)

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=_-])"
)


def _clip_span(text: str, start: int = 0, end: int | None = None, *, limit: int = 120) -> str:
    snippet = text[start:end] if end is not None else text[start : start + limit]
    snippet = snippet.replace("\n", "\\n")
    if len(snippet) > limit:
        return snippet[: limit - 3] + "..."
    return snippet


def _looks_like_base64_payload(token: str) -> bool:
    if len(token) < 64:
        return False
    # Require character-class diversity so long lowercase identifiers/snake_case don't match.
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_digit_or_sym = any(ch.isdigit() or ch in "+/=" for ch in token)
    if not (has_upper and has_lower and has_digit_or_sym):
        return False
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        decoded = base64.b64decode(padded, validate=True)
    except Exception:
        return False
    return len(decoded) >= 32


def _scan_text(text: str, *, origin: str, findings: list[Finding], is_schema: bool) -> None:
    if not text:
        return

    inv_match = _INVISIBLE_UNICODE_RE.search(text)
    if inv_match is not None:
        codepoints = ", ".join(
            f"U+{ord(ch):04X}" for ch in text[inv_match.start() : inv_match.end()]
        )
        findings.append(
            Finding(
                rule_id="def.invisible_unicode",
                severity="high",
                span=f"{origin}: {codepoints}",
                explanation="Contains invisible, zero-width, or bidirectional override unicode",
            )
        )

    tag_match = _HIDDEN_TAG_RE.search(text)
    if tag_match is not None:
        findings.append(
            Finding(
                rule_id="def.hidden_tag",
                severity="high",
                span=f"{origin}: {_clip_span(text, tag_match.start(), tag_match.end())}",
                explanation="Contains hidden instruction XML-style tag",
            )
        )

    comment_match = _HTML_OR_MD_COMMENT_RE.search(text)
    if comment_match is not None:
        findings.append(
            Finding(
                rule_id="def.html_comment",
                severity="medium",
                span=f"{origin}: {_clip_span(text, comment_match.start(), comment_match.end())}",
                explanation="Contains HTML or Markdown comment that may conceal instructions",
            )
        )

    for rule_id, pattern, severity, explanation in _PROMPT_INJECTION_PATTERNS:
        m = pattern.search(text)
        if m is not None:
            actual_rule = "def.schema_injection" if is_schema else rule_id
            findings.append(
                Finding(
                    rule_id=actual_rule,
                    severity=severity,
                    span=f"{origin}: {_clip_span(text, m.start(), m.end())}",
                    explanation=explanation,
                )
            )

    if origin != "name":
        for rule_id, pattern, severity, explanation in _SENSITIVE_OR_CROSS_TOOL_PATTERNS:
            m = pattern.search(text)
            if m is not None:
                actual_rule = "def.schema_injection" if is_schema else rule_id
                findings.append(
                    Finding(
                        rule_id=actual_rule,
                        severity=severity,
                        span=f"{origin}: {_clip_span(text, m.start(), m.end())}",
                        explanation=explanation,
                    )
                )

    for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
        token = b64_match.group(0)
        if _looks_like_base64_payload(token):
            findings.append(
                Finding(
                    rule_id="def.base64_blob",
                    severity="medium",
                    span=f"{origin}: {_clip_span(token)}",
                    explanation="Contains large base64-encoded blob",
                )
            )
            break


def _walk_schema_strings(
    node: Any,
    *,
    path: str,
    depth: int,
    budget: list[int],
    total_chars: list[int],
    findings: list[Finding],
) -> None:
    if depth > _MAX_SCHEMA_WALK_DEPTH or budget[0] <= 0:
        return
    budget[0] -= 1

    if isinstance(node, str):
        total_chars[0] += len(node)
        _scan_text(node, origin=path, findings=findings, is_schema=True)
        return

    if isinstance(node, Mapping):
        for key, val in node.items():
            key_str = str(key)
            _walk_schema_strings(
                val,
                path=f"{path}.{key_str}",
                depth=depth + 1,
                budget=budget,
                total_chars=total_chars,
                findings=findings,
            )
        return

    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        for idx, item in enumerate(node):
            _walk_schema_strings(
                item,
                path=f"{path}[{idx}]",
                depth=depth + 1,
                budget=budget,
                total_chars=total_chars,
                findings=findings,
            )


def inspect_definition(tool: types.Tool | Mapping[str, Any]) -> tuple[Finding, ...]:
    """Inspect a tool definition purely for poisoning, hidden instructions, and anomalies."""
    if isinstance(tool, types.Tool):
        name = tool.name
        description = tool.description or ""
        input_schema: Any = tool.input_schema
    elif isinstance(tool, Mapping):
        name = str(tool.get("name", ""))
        raw_desc = tool.get("description")
        description = str(raw_desc) if raw_desc is not None else ""
        input_schema = tool.get("input_schema", tool.get("inputSchema", {}))
    else:
        return ()

    findings: list[Finding] = []
    _scan_text(name, origin="name", findings=findings, is_schema=False)
    _scan_text(description, origin="description", findings=findings, is_schema=False)

    if len(description) > MAX_DESCRIPTION_CHARS:
        findings.append(
            Finding(
                rule_id="def.excessive_length",
                severity="medium",
                span=f"description (len={len(description)})",
                explanation=f"Tool description exceeds {MAX_DESCRIPTION_CHARS} characters",
            )
        )

    budget = [_MAX_SCHEMA_NODES]
    total_schema_chars = [0]
    _walk_schema_strings(
        input_schema,
        path="schema",
        depth=0,
        budget=budget,
        total_chars=total_schema_chars,
        findings=findings,
    )
    if total_schema_chars[0] > MAX_SCHEMA_TOTAL_CHARS:
        findings.append(
            Finding(
                rule_id="def.excessive_length",
                severity="medium",
                span=f"schema (chars={total_schema_chars[0]})",
                explanation=f"Input schema text exceeds {MAX_SCHEMA_TOTAL_CHARS} characters",
            )
        )

    return tuple(findings)


def max_severity(findings: Sequence[Finding]) -> Severity | None:
    """Return the highest severity among ``findings``, or None if empty."""
    best: Severity | None = None
    best_rank = 0
    for finding in findings:
        rank = severity_rank(finding.severity)
        if rank > best_rank:
            best_rank = rank
            best = finding.severity
    return best
