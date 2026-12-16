"""Run-scoped data provenance: normalization, fingerprinting, flow checks, and store."""

from mcpgw.provenance.fingerprint import (
    compute_shingles,
    extract_high_entropy_tokens,
    fingerprint_text,
    is_high_entropy_token,
    pack_fingerprints,
    unpack_fingerprints,
)
from mcpgw.provenance.flows import check_flow, check_fragmented_flow, extract_leaf_fields
from mcpgw.provenance.models import (
    DEFAULT_SHINGLE_THRESHOLD,
    MAX_FINGERPRINTS_PER_RUN,
    MIN_HIGH_ENTROPY_LEN,
    SHINGLE_SIZE,
    DeepFacts,
    FingerprintSet,
    FlowResult,
    RunProvenance,
)
from mcpgw.provenance.normalize import (
    extract_decode_candidates,
    flatten_arguments,
    normalize_text,
    strip_invisible_chars,
)
from mcpgw.provenance.store import RunStore

__all__ = [
    "DEFAULT_SHINGLE_THRESHOLD",
    "DeepFacts",
    "FingerprintSet",
    "FlowResult",
    "MAX_FINGERPRINTS_PER_RUN",
    "MIN_HIGH_ENTROPY_LEN",
    "RunProvenance",
    "RunStore",
    "SHINGLE_SIZE",
    "check_flow",
    "check_fragmented_flow",
    "compute_shingles",
    "extract_decode_candidates",
    "extract_high_entropy_tokens",
    "extract_leaf_fields",
    "fingerprint_text",
    "flatten_arguments",
    "is_high_entropy_token",
    "normalize_text",
    "pack_fingerprints",
    "strip_invisible_chars",
    "unpack_fingerprints",
]
