"""Append-only SHA-256 hash-chained evidence log and Ed25519 checkpoint signing."""

from mcpgw.evidence.anchors import (
    AnchorRecord,
    CheckpointAnchor,
    FileAppendAnchor,
    S3ObjectLockAnchor,
    WebhookAnchor,
    build_checkpoint_anchors,
    load_anchor_records_from_file,
    verify_against_anchors,
)
from mcpgw.evidence.canonical import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    canonical_json,
    compute_record_hash,
    hash_arguments,
)
from mcpgw.evidence.keys import (
    SigningKey,
    canonical_checkpoint_payload,
    compute_key_id,
    generate_ed25519_keypair,
    load_private_key,
    load_public_keyring,
    verify_checkpoint_signature,
)
from mcpgw.evidence.store import (
    CheckpointRow,
    EvidenceInput,
    EvidenceRow,
    EvidenceStore,
    VerificationIssue,
    VerificationResult,
    format_evidence_row,
)

__all__ = [
    "AnchorRecord",
    "CheckpointAnchor",
    "CheckpointRow",
    "EVIDENCE_SCHEMA_VERSION",
    "EvidenceInput",
    "EvidenceRow",
    "EvidenceStore",
    "FileAppendAnchor",
    "GENESIS_HASH",
    "S3ObjectLockAnchor",
    "SigningKey",
    "VerificationIssue",
    "VerificationResult",
    "WebhookAnchor",
    "build_checkpoint_anchors",
    "canonical_checkpoint_payload",
    "canonical_json",
    "compute_key_id",
    "compute_record_hash",
    "format_evidence_row",
    "generate_ed25519_keypair",
    "hash_arguments",
    "load_anchor_records_from_file",
    "load_private_key",
    "load_public_keyring",
    "verify_against_anchors",
    "verify_checkpoint_signature",
]
