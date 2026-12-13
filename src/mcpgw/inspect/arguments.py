"""Pure argument inspector detecting secrets, path traversal, sinks, and size anomalies."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from mcpgw.inspect.models import Finding

DEFAULT_MAX_ARG_CHARS = 16_384
DEFAULT_MAX_ARG_DEPTH = 20

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("api_key_sk", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("mcpgw_api_key", re.compile(r"\bmcpgw_[A-Za-z0-9_-]+_[0-9a-fA-F]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    (
        "bearer_header",
        re.compile(r"(?i:authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/-]{12,}"),
    ),
    (
        "inline_credential",
        re.compile(
            r"(?i:\b(?:password|passwd|api_?key|secret|token)\s*[:=]\s*)['\"]?[^\s'\"]{12,}"
        ),
    ),
)

_COMBINED_SECRET_RE = re.compile(
    "|".join(f"(?P<{pat_name}>{pat.pattern})" for pat_name, pat in SECRET_PATTERNS)
)

_PATH_TRAVERSAL_RE = re.compile(
    r"(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e(?:%2f|%5c|/)|/(?:etc/passwd|etc/shadow|root/\.ssh)|(?:~|/home/[^/\s]+|/Users/[^/\s]+)/\.ssh/|(?<![A-Za-z0-9])id_(?:rsa|ed25519)\b|(?:^|[/\\])\.env(?:\.[A-Za-z0-9_-]+)?$"
)
_URL_SINK_RE = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
_LOCALHOST_URL_RE = re.compile(
    r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)", re.IGNORECASE
)
_EMAIL_SINK_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _walk_args(
    value: object,
    path: str,
    depth: int,
    out_strings: list[tuple[str, str]],
    max_depth_seen: list[int],
) -> None:
    if depth > max_depth_seen[0]:
        max_depth_seen[0] = depth
    if depth > DEFAULT_MAX_ARG_DEPTH + 4 or value is None:
        return
    if isinstance(value, str):
        out_strings.append((path, value))
        return
    if isinstance(value, bool | int | float):
        out_strings.append((path, str(value)))
        return
    if isinstance(value, Mapping):
        for k in sorted(value.keys(), key=lambda x: str(x)):
            child_path = f"{path}.{k}" if path else str(k)
            _walk_args(value[k], child_path, depth + 1, out_strings, max_depth_seen)
        return
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        for idx, item in enumerate(value):
            _walk_args(item, f"{path}[{idx}]", depth + 1, out_strings, max_depth_seen)


def inspect_arguments(
    arguments: Mapping[str, object],
    *,
    max_arg_chars: int = DEFAULT_MAX_ARG_CHARS,
    max_depth: int = DEFAULT_MAX_ARG_DEPTH,
) -> list[Finding]:
    """Inspect tool call arguments purely for secrets, traversal, sinks, and size anomalies."""
    strings: list[tuple[str, str]] = []
    max_depth_seen = [0]
    _walk_args(arguments, "", 0, strings, max_depth_seen)

    findings: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(rule_id: str, severity: str, span: str, explanation: str) -> None:
        key = (rule_id, span)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,  # type: ignore[arg-type]
                span=span[:160],
                explanation=explanation,
            )
        )

    total_chars = 0
    for field_path, text in strings:
        total_chars += len(text)
        field_label = field_path or "<root>"

        for m_sec in _COMBINED_SECRET_RE.finditer(text):
            pat_name = m_sec.lastgroup or "secret"
            _add(
                "arg.secret_pattern",
                "high",
                f"{field_label} ({pat_name}, redacted)",
                f"Argument '{field_label}' matches credential/secret pattern ({pat_name}).",
            )

        m_trav = _PATH_TRAVERSAL_RE.search(text)
        if m_trav:
            _add(
                "arg.path_traversal",
                "high",
                f"{field_label}: {m_trav.group(0)}",
                f"Argument '{field_label}' contains path traversal or sensitive system path.",
            )

        for m_url in _URL_SINK_RE.finditer(text):
            url = m_url.group(0)
            if not _LOCALHOST_URL_RE.match(url):
                _add(
                    "arg.url_sink",
                    "low",
                    f"{field_label}: {url[:80]}",
                    f"Argument '{field_label}' targets an external HTTP(S) URL.",
                )

        for m_email in _EMAIL_SINK_RE.finditer(text):
            _add(
                "arg.email_sink",
                "low",
                f"{field_label}: {m_email.group(0)[:80]}",
                f"Argument '{field_label}' contains an email address target.",
            )

    if total_chars > max_arg_chars:
        _add(
            "arg.size_anomaly",
            "medium",
            f"total_chars={total_chars}",
            f"Combined argument length ({total_chars} chars) exceeds {max_arg_chars}.",
        )

    if max_depth_seen[0] > max_depth:
        _add(
            "arg.size_anomaly",
            "medium",
            f"nesting_depth={max_depth_seen[0]}",
            f"Argument nesting depth ({max_depth_seen[0]}) exceeds {max_depth}.",
        )

    return findings
