"""Pure text fingerprinting using hashed 12-char shingles and high-entropy tokens."""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter

from mcpgw.provenance.models import (
    MAX_FINGERPRINTS_PER_RUN,
    MIN_HIGH_ENTROPY_LEN,
    SHINGLE_SIZE,
    FingerprintSet,
)
from mcpgw.provenance.normalize import normalize_text, strip_invisible_chars

# Candidate token boundaries preserve case & digits while splitting on URL/key delimiters.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{8,}")
_FAST_TOKEN_SIGNAL_RE = re.compile(r"[0-9A-Z_-]")
_MAX_SHINGLE_INPUT_CHARS = 65_536
_DIGEST_SIZE = 8
_PACK_MAGIC = b"MFP1"


def _hash8(prefix: bytes, item: str) -> bytes:
    return hashlib.sha256(prefix + item.encode("utf-8")).digest()[:_DIGEST_SIZE]


def _shannon_entropy(token: str) -> float:
    counts = Counter(token)
    total = len(token)
    if total == 0:
        return 0.0
    return -sum((cnt / total) * math.log2(cnt / total) for cnt in counts.values())


def is_high_entropy_token(token: str) -> bool:
    """Return True if ``token`` resembles an identifier/secret (>= 8 chars) rather than prose."""
    tok_len = len(token)
    if tok_len < MIN_HIGH_ENTROPY_LEN:
        return False
    # Fast C-level reject for ordinary single-case alphabetic words under 16 chars.
    if tok_len < 16 and token.isalpha() and (token.islower() or token.isupper()):
        return False
    has_digit = any(ch.isdigit() for ch in token)
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_symbol = any(not ch.isalnum() for ch in token)
    classes = int(has_digit) + int(has_lower) + int(has_upper) + int(has_symbol)

    if not has_digit and classes < 3 and tok_len < 16:
        return False

    entropy = _shannon_entropy(token)
    # Reject long repeating runs like "AAAAAAAA" or "00000000".
    if entropy < 2.2:
        return False
    if has_digit and (has_lower or has_upper or classes >= 2) and entropy >= 2.6:
        return True
    if classes >= 3 and entropy >= 2.8:
        return True
    return tok_len >= 16 and entropy >= 3.5


def extract_high_entropy_tokens(text: str) -> set[str]:
    """Return normalized high-entropy tokens extracted from ``text``."""
    cleaned = strip_invisible_chars(text[:_MAX_SHINGLE_INPUT_CHARS])
    tokens: set[str] = set()
    for match in _TOKEN_RE.finditer(cleaned):
        raw_tok = match.group(0).strip(".,:;!?'\"")
        if len(raw_tok) < MIN_HIGH_ENTROPY_LEN:
            continue
        if len(raw_tok) < 16 and _FAST_TOKEN_SIGNAL_RE.search(raw_tok) is None:
            continue
        if is_high_entropy_token(raw_tok):
            tokens.add(normalize_text(raw_tok))
    return tokens


def compute_shingles(normalized_text: str, *, size: int = SHINGLE_SIZE) -> frozenset[bytes]:
    """Hash overlapping ``size``-character windows over normalized text."""
    bounded = normalized_text[:_MAX_SHINGLE_INPUT_CHARS]
    if len(bounded) < size:
        return frozenset()
    sha256 = hashlib.sha256
    digest_size = _DIGEST_SIZE
    if bounded.isascii():
        raw = bounded.encode("ascii")
        unique_windows = {raw[i : i + size] for i in range(len(raw) - size + 1)}
        return frozenset(sha256(b"s:" + w).digest()[:digest_size] for w in unique_windows)
    unique_chars = {bounded[i : i + size] for i in range(len(bounded) - size + 1)}
    return frozenset(sha256(b"s:" + w.encode("utf-8")).digest()[:digest_size] for w in unique_chars)


def fingerprint_text(
    text: str,
    *,
    max_fingerprints: int = MAX_FINGERPRINTS_PER_RUN,
) -> FingerprintSet:
    """Build a one-way ``FingerprintSet`` from text without keeping raw content."""
    if not text or max_fingerprints <= 0:
        return FingerprintSet()
    norm = normalize_text(text)
    raw_tokens = extract_high_entropy_tokens(text)
    raw_token_hashes = {_hash8(b"t:", tok) for tok in raw_tokens}
    if len(raw_token_hashes) > max_fingerprints:
        return FingerprintSet(tokens=frozenset(sorted(raw_token_hashes)[:max_fingerprints]))

    remaining = max_fingerprints - len(raw_token_hashes)
    shingles = compute_shingles(norm)
    if len(shingles) > remaining:
        shingles = frozenset(sorted(shingles)[:remaining])

    return FingerprintSet(
        shingles=shingles,
        tokens=frozenset(raw_token_hashes),
    )


def pack_fingerprints(fp: FingerprintSet) -> bytes:
    """Serialize a ``FingerprintSet`` into a compact binary BLOB for SQLite storage."""
    if not fp:
        return b""
    shingles_sorted = sorted(fp.shingles)
    tokens_sorted = sorted(fp.tokens)
    header = struct.pack(">4sII", _PACK_MAGIC, len(shingles_sorted), len(tokens_sorted))
    return header + b"".join(shingles_sorted) + b"".join(tokens_sorted)


def unpack_fingerprints(blob: bytes | None) -> FingerprintSet:
    """Deserialize a packed binary BLOB from ``run_labels.fingerprints``."""
    if not blob:
        return FingerprintSet()
    if len(blob) < 12 or blob[:4] != _PACK_MAGIC:
        return FingerprintSet()
    shingle_count, token_count = struct.unpack(">II", blob[4:12])
    expected_len = 12 + (shingle_count + token_count) * _DIGEST_SIZE
    if len(blob) != expected_len:
        return FingerprintSet()
    pos = 12
    shingles: set[bytes] = set()
    for _ in range(shingle_count):
        shingles.add(blob[pos : pos + _DIGEST_SIZE])
        pos += _DIGEST_SIZE
    tokens: set[bytes] = set()
    for _ in range(token_count):
        tokens.add(blob[pos : pos + _DIGEST_SIZE])
        pos += _DIGEST_SIZE
    return FingerprintSet(shingles=frozenset(shingles), tokens=frozenset(tokens))


def cap_fingerprints_for_budget(
    existing_count: int,
    addition: FingerprintSet,
    *,
    max_per_run: int = MAX_FINGERPRINTS_PER_RUN,
) -> FingerprintSet:
    """Trim ``addition`` so ``existing_count + len(trimmed) <= max_per_run``."""
    budget = max(0, max_per_run - existing_count)
    if budget == 0 or not addition:
        return FingerprintSet()
    if len(addition) <= budget:
        return addition
    # Prioritize high-entropy tokens before general shingles when approaching cap.
    kept_tokens = sorted(addition.tokens)[:budget]
    rem = budget - len(kept_tokens)
    kept_shingles = sorted(addition.shingles)[:rem] if rem > 0 else []
    return FingerprintSet(shingles=frozenset(kept_shingles), tokens=frozenset(kept_tokens))
