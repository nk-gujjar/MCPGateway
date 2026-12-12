"""mcpgw evidence package: canonical JSON, hashing, and SQLite WAL evidence store."""

from mcpgw.evidence.canonical import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    canonical_json,
    compute_record_hash,
    hash_arguments,
)
from mcpgw.evidence.store import (
    EvidenceInput,
    EvidenceRow,
    EvidenceStore,
    VerificationIssue,
    VerificationResult,
    format_evidence_row,
    parse_sqlite_path,
)

__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "EvidenceInput",
    "EvidenceRow",
    "EvidenceStore",
    "GENESIS_HASH",
    "VerificationIssue",
    "VerificationResult",
    "canonical_json",
    "compute_record_hash",
    "format_evidence_row",
    "hash_arguments",
    "parse_sqlite_path",
]
