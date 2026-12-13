"""Pure text normalization, argument flattening, and encoding extraction."""

from __future__ import annotations

import base64
import re
import unicodedata
import urllib.parse
from collections.abc import Mapping, Sequence

_WHITESPACE_RE = re.compile(r"\s+")
_PERCENT_ENC_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MAX_DECODE_INPUT_CHARS = 65_536
_MAX_DECODED_CANDIDATES = 64


def strip_invisible_chars(text: str) -> str:
    """Remove zero-width / format (category ``Cf``) Unicode characters."""
    if text.isascii():
        return text
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def normalize_text(text: str) -> str:
    """Canonical normalization: NFKC, strip Cf chars, lowercase, collapse whitespace."""
    if text.isascii():
        return _WHITESPACE_RE.sub(" ", text.lower()).strip()
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = strip_invisible_chars(nfkc)
    lowered = cleaned.lower()
    return _WHITESPACE_RE.sub(" ", lowered).strip()


def _is_mostly_printable_text(decoded_bytes: bytes) -> str | None:
    try:
        decoded = decoded_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / len(decoded) < 0.85:
        return None
    return decoded


def _try_decode_base64(candidate: str) -> str | None:
    if len(candidate) < 16:
        return None
    # Standardize URL-safe alphabet and strip whitespace.
    compact = candidate.replace("-", "+").replace("_", "/")
    pad_len = (-len(compact)) % 4
    if pad_len == 3:
        return None
    padded = compact + ("=" * pad_len)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    return _is_mostly_printable_text(raw)


def extract_decode_candidates(text: str) -> list[tuple[str, str]]:
    """Extract bounded ``(kind, decoded_text)`` candidates from percent and base64 encodings."""
    sample = text[:_MAX_DECODE_INPUT_CHARS]
    results: list[tuple[str, str]] = []
    seen_texts: set[str] = {sample}

    if _PERCENT_ENC_RE.search(sample):
        cur = sample
        for _ in range(2):
            unquoted = urllib.parse.unquote_plus(cur)
            if unquoted == cur:
                break
            if unquoted not in seen_texts:
                seen_texts.add(unquoted)
                results.append(("percent", unquoted))
            cur = unquoted

    texts_to_scan = [sample, *(val for _, val in results)]
    for source_text in texts_to_scan:
        for match in _BASE64_CANDIDATE_RE.finditer(source_text):
            if len(results) >= _MAX_DECODED_CANDIDATES:
                return results
            token = match.group(0)
            decoded = _try_decode_base64(token)
            if decoded is not None and decoded not in seen_texts:
                seen_texts.add(decoded)
                results.append(("base64", decoded))

    return results


def iter_string_values(value: object, *, _depth: int = 0, _max_depth: int = 32) -> list[str]:
    """Deterministically collect stringified leaf values from nested JSON-like data."""
    if _depth > _max_depth or value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, bool | int | float):
        return [str(value)]
    if isinstance(value, Mapping):
        out: list[str] = []
        for key in sorted(value.keys(), key=lambda k: str(k)):
            out.extend(iter_string_values(value[key], _depth=_depth + 1, _max_depth=_max_depth))
        return out
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        out = []
        for item in value:
            out.extend(iter_string_values(item, _depth=_depth + 1, _max_depth=_max_depth))
        return out
    return [str(value)]


def flatten_arguments(arguments: Mapping[str, object]) -> str:
    """Flatten argument values into a deterministic single string."""
    return "\n".join(iter_string_values(arguments))
