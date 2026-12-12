"""Pure canonical JSON serialization and SHA-256 chain hashing helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

GENESIS_HASH = "0" * 64
EVIDENCE_SCHEMA_VERSION = 1


def canonical_json(data: Any) -> str:
    """Serialize ``data`` deterministically as UTF-8 canonical JSON without NaN."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def hash_arguments(arguments: Mapping[str, Any] | None) -> str:
    """Compute the SHA-256 hex digest of canonicalized tool arguments."""
    payload = canonical_json(dict(arguments or {}))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_record_hash(prev_hash: str, record_without_hashes: Mapping[str, Any]) -> str:
    """Compute ``sha256(prev_hash + canonical_json(record_without_hashes))``."""
    material = prev_hash + canonical_json(record_without_hashes)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
