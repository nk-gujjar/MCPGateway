"""Append-only SQLite WAL hash-chained evidence log, checkpoints, export, and verifier."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mcpgw import __version__
from mcpgw.evidence.canonical import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    canonical_json,
    compute_record_hash,
)
from mcpgw.evidence.keys import SigningKey, verify_checkpoint_signature

_CREATE_EVIDENCE_SQL = """
CREATE TABLE IF NOT EXISTS evidence (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  schema_version INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL,
  ts TEXT NOT NULL,
  request_id TEXT,
  run_id TEXT,
  binding TEXT,
  identity TEXT,
  kind TEXT NOT NULL,
  server TEXT,
  tool TEXT,
  args_hash TEXT,
  labels TEXT,
  findings TEXT,
  decision TEXT,
  reason TEXT,
  rule_id TEXT,
  policy_version TEXT,
  mode TEXT,
  would_deny INTEGER DEFAULT 0,
  latency_ms REAL
);
"""

_CREATE_CHECKPOINTS_SQL = """
CREATE TABLE IF NOT EXISTS checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seq_from INTEGER NOT NULL,
  seq_to INTEGER NOT NULL,
  last_hash TEXT NOT NULL,
  ts TEXT NOT NULL,
  key_id TEXT NOT NULL,
  signature BLOB NOT NULL
);
"""

_CREATE_EVIDENCE_META_SQL = """
CREATE TABLE IF NOT EXISTS evidence_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""

IssueKind = Literal[
    "gap",
    "link_mismatch",
    "hash_mismatch",
    "unsupported_schema",
    "checkpoint_missing",
    "checkpoint_gap",
    "checkpoint_key_unknown",
    "checkpoint_signature_invalid",
    "checkpoint_hash_mismatch",
]


def parse_sqlite_path(url_or_path: str | Path) -> Path:
    """Resolve a ``sqlite:///...`` URL or filesystem path to a Path."""
    if isinstance(url_or_path, Path):
        return url_or_path
    text = url_or_path.strip()
    if text.startswith("sqlite:///"):
        return Path(text[len("sqlite:///") :])
    if text.startswith("sqlite://"):
        return Path(text[len("sqlite://") :])
    return Path(text)


@dataclass(frozen=True)
class EvidenceInput:
    """Fields supplied when appending a new evidence record."""

    kind: Literal["call", "admin", "refresh", "approval"]
    identity: str | None = None
    request_id: str | None = None
    run_id: str | None = None
    binding: str | None = None
    server: str | None = None
    tool: str | None = None
    args_hash: str | None = None
    labels: Sequence[str] | None = None
    findings: Sequence[str] | None = None
    decision: str | None = None
    reason: str | None = None
    rule_id: str | None = None
    policy_version: str | None = None
    mode: str | None = None
    would_deny: bool = False
    latency_ms: float | None = None
    ts: str | None = None


@dataclass(frozen=True)
class EvidenceRow:
    """Stored evidence row including chain metadata."""

    seq: int
    schema_version: int
    prev_hash: str
    record_hash: str
    ts: str
    request_id: str | None
    run_id: str | None
    binding: str | None
    identity: str | None
    kind: str
    server: str | None
    tool: str | None
    args_hash: str | None
    labels: str | None
    findings: str | None
    decision: str | None
    reason: str | None
    rule_id: str | None
    policy_version: str | None
    mode: str | None
    would_deny: int
    latency_ms: float | None

    def payload_without_hashes(self) -> dict[str, Any]:
        """Return the canonicalizable dict used when computing ``record_hash``."""
        return {
            "seq": self.seq,
            "schema_version": self.schema_version,
            "ts": self.ts,
            "request_id": self.request_id,
            "run_id": self.run_id,
            "binding": self.binding,
            "identity": self.identity,
            "kind": self.kind,
            "server": self.server,
            "tool": self.tool,
            "args_hash": self.args_hash,
            "labels": self.labels,
            "findings": self.findings,
            "decision": self.decision,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "policy_version": self.policy_version,
            "mode": self.mode,
            "would_deny": self.would_deny,
            "latency_ms": self.latency_ms,
        }

    def to_export_dict(self) -> dict[str, Any]:
        """Return full deterministic export mapping for JSONL serialization."""
        out = self.payload_without_hashes()
        out["prev_hash"] = self.prev_hash
        out["record_hash"] = self.record_hash
        return out

    def to_otlp_log_record(self) -> dict[str, Any]:
        """Return an OTLP JSON LogRecord suitable for SIEM / OTel Collector ingestion."""
        try:
            dt = datetime.fromisoformat(self.ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            time_unix_nano = str(int(dt.timestamp() * 1_000_000_000))
        except ValueError:
            time_unix_nano = "0"

        severity_text = "INFO"
        severity_num = 9
        if self.decision in ("deny", "error", "quarantine") or self.would_deny:
            severity_text = "WARN"
            severity_num = 13

        attrs = [
            {"key": "mcpgw.seq", "value": {"intValue": str(self.seq)}},
            {"key": "mcpgw.kind", "value": {"stringValue": self.kind}},
            {"key": "mcpgw.record_hash", "value": {"stringValue": self.record_hash}},
            {"key": "mcpgw.prev_hash", "value": {"stringValue": self.prev_hash}},
            {"key": "mcpgw.would_deny", "value": {"boolValue": bool(self.would_deny)}},
        ]
        for k, v in (
            ("mcpgw.identity", self.identity),
            ("mcpgw.run_id", self.run_id),
            ("mcpgw.binding", self.binding),
            ("mcpgw.server", self.server),
            ("mcpgw.tool", self.tool),
            ("mcpgw.decision", self.decision),
            ("mcpgw.reason", self.reason),
            ("mcpgw.rule_id", self.rule_id),
            ("mcpgw.mode", self.mode),
            ("mcpgw.policy_version", self.policy_version),
        ):
            if v is not None:
                attrs.append({"key": k, "value": {"stringValue": str(v)}})

        return {
            "timeUnixNano": time_unix_nano,
            "severityNumber": severity_num,
            "severityText": severity_text,
            "body": {"stringValue": canonical_json(self.to_export_dict())},
            "attributes": attrs,
        }


@dataclass(frozen=True)
class CheckpointRow:
    """Signed checkpoint covering ``seq_from..seq_to`` in the evidence log."""

    id: int
    seq_from: int
    seq_to: int
    last_hash: str
    ts: str
    key_id: str
    signature: bytes

    def to_export_dict(self) -> dict[str, Any]:
        """Return deterministic export dict with hex-encoded Ed25519 signature."""
        return {
            "type": "checkpoint",
            "id": self.id,
            "seq_from": self.seq_from,
            "seq_to": self.seq_to,
            "last_hash": self.last_hash,
            "ts": self.ts,
            "key_id": self.key_id,
            "signature_hex": self.signature.hex(),
        }


@dataclass(frozen=True)
class VerificationIssue:
    """Single chain or checkpoint integrity anomaly detected during verification."""

    seq: int
    kind: IssueKind
    detail: str


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying the hash chain and checkpoints in an evidence database."""

    ok: bool
    checked_count: int
    first_bad_seq: int | None
    issues: tuple[VerificationIssue, ...]
    checkpoint_count: int = 0
    last_verified_checkpoint: CheckpointRow | None = None


def _row_from_tuple(row: tuple[Any, ...]) -> EvidenceRow:
    return EvidenceRow(
        seq=int(row[0]),
        schema_version=int(row[1]),
        prev_hash=str(row[2]),
        record_hash=str(row[3]),
        ts=str(row[4]),
        request_id=row[5],
        run_id=row[6],
        binding=row[7],
        identity=row[8],
        kind=str(row[9]),
        server=row[10],
        tool=row[11],
        args_hash=row[12],
        labels=row[13],
        findings=row[14],
        decision=row[15],
        reason=row[16],
        rule_id=row[17],
        policy_version=row[18],
        mode=row[19],
        would_deny=int(row[20] or 0),
        latency_ms=float(row[21]) if row[21] is not None else None,
    )


def _checkpoint_from_tuple(row: tuple[Any, ...]) -> CheckpointRow:
    return CheckpointRow(
        id=int(row[0]),
        seq_from=int(row[1]),
        seq_to=int(row[2]),
        last_hash=str(row[3]),
        ts=str(row[4]),
        key_id=str(row[5]),
        signature=bytes(row[6]),
    )


class EvidenceStore:
    """SQLite WAL-backed append-only evidence store with hash chaining and Ed25519 checkpoints."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = parse_sqlite_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(_CREATE_EVIDENCE_SQL)
        self._conn.execute(_CREATE_CHECKPOINTS_SQL)
        self._conn.execute(_CREATE_EVIDENCE_META_SQL)
        self._migrate_schema()
        self._conn.commit()
        self._write_lock = asyncio.Lock()

    def _migrate_schema(self) -> None:
        """Idempotently migrate legacy evidence tables to the current schema_version."""
        cols = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(evidence)").fetchall()}
        if "schema_version" not in cols:
            self._conn.execute(
                "ALTER TABLE evidence ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1"
            )
        user_ver = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        if user_ver < EVIDENCE_SCHEMA_VERSION:
            self._conn.execute(f"PRAGMA user_version = {int(EVIDENCE_SCHEMA_VERSION)}")

    def schema_version(self) -> int:
        """Return SQLite PRAGMA user_version for this evidence database."""
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def ping(self) -> None:
        """Verify the evidence SQLite connection is readable/writable."""
        self._conn.execute("SELECT 1").fetchone()

    def append_sync(self, entry: EvidenceInput) -> EvidenceRow:
        """Append one hash-chained record synchronously inside an immediate transaction."""
        ts = entry.ts or datetime.now(tz=UTC).isoformat()
        labels_json = canonical_json(list(entry.labels)) if entry.labels is not None else None
        findings_json = canonical_json(list(entry.findings)) if entry.findings is not None else None
        would_deny_int = 1 if entry.would_deny else 0
        latency_val = round(float(entry.latency_ms), 4) if entry.latency_ms is not None else None

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            last = cur.execute(
                "SELECT seq, record_hash FROM evidence ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if last is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(last[0]) + 1
                prev_hash = str(last[1])

            payload = {
                "seq": next_seq,
                "schema_version": EVIDENCE_SCHEMA_VERSION,
                "ts": ts,
                "request_id": entry.request_id,
                "run_id": entry.run_id,
                "binding": entry.binding,
                "identity": entry.identity,
                "kind": entry.kind,
                "server": entry.server,
                "tool": entry.tool,
                "args_hash": entry.args_hash,
                "labels": labels_json,
                "findings": findings_json,
                "decision": entry.decision,
                "reason": entry.reason,
                "rule_id": entry.rule_id,
                "policy_version": entry.policy_version,
                "mode": entry.mode,
                "would_deny": would_deny_int,
                "latency_ms": latency_val,
            }
            record_hash = compute_record_hash(prev_hash, payload)
            cur.execute(
                """
                INSERT INTO evidence (
                  seq, schema_version, prev_hash, record_hash, ts,
                  request_id, run_id, binding, identity, kind,
                  server, tool, args_hash, labels, findings,
                  decision, reason, rule_id, policy_version, mode,
                  would_deny, latency_ms
                ) VALUES (
                  ?, ?, ?, ?, ?,
                  ?, ?, ?, ?, ?,
                  ?, ?, ?, ?, ?,
                  ?, ?, ?, ?, ?,
                  ?, ?
                )
                """,
                (
                    next_seq,
                    EVIDENCE_SCHEMA_VERSION,
                    prev_hash,
                    record_hash,
                    ts,
                    entry.request_id,
                    entry.run_id,
                    entry.binding,
                    entry.identity,
                    entry.kind,
                    entry.server,
                    entry.tool,
                    entry.args_hash,
                    labels_json,
                    findings_json,
                    entry.decision,
                    entry.reason,
                    entry.rule_id,
                    entry.policy_version,
                    entry.mode,
                    would_deny_int,
                    latency_val,
                ),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

        return EvidenceRow(
            seq=next_seq,
            schema_version=EVIDENCE_SCHEMA_VERSION,
            prev_hash=prev_hash,
            record_hash=record_hash,
            ts=ts,
            request_id=entry.request_id,
            run_id=entry.run_id,
            binding=entry.binding,
            identity=entry.identity,
            kind=entry.kind,
            server=entry.server,
            tool=entry.tool,
            args_hash=entry.args_hash,
            labels=labels_json,
            findings=findings_json,
            decision=entry.decision,
            reason=entry.reason,
            rule_id=entry.rule_id,
            policy_version=entry.policy_version,
            mode=entry.mode,
            would_deny=would_deny_int,
            latency_ms=latency_val,
        )

    async def append(self, entry: EvidenceInput) -> EvidenceRow:
        """Serialize appends in-process and write to SQLite WAL."""
        async with self._write_lock:
            return self.append_sync(entry)

    def create_checkpoint_sync(
        self,
        signer: SigningKey,
        *,
        ts: str | None = None,
    ) -> CheckpointRow | None:
        """Sign and append a checkpoint covering un-checkpointed records (None if up to date)."""
        ts_val = ts or datetime.now(tz=UTC).isoformat()
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            last_cp = cur.execute(
                "SELECT seq_to FROM checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
            next_from = int(last_cp[0]) + 1 if last_cp is not None else 1

            last_ev = cur.execute(
                "SELECT seq, record_hash FROM evidence ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if last_ev is None or int(last_ev[0]) < next_from:
                self._conn.commit()
                return None

            seq_to = int(last_ev[0])
            last_hash = str(last_ev[1])
            signature = signer.sign_checkpoint(
                seq_from=next_from,
                seq_to=seq_to,
                last_hash=last_hash,
                ts=ts_val,
            )
            cur.execute(
                """
                INSERT INTO checkpoints (
                  seq_from, seq_to, last_hash, ts, key_id, signature
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (next_from, seq_to, last_hash, ts_val, signer.key_id, signature),
            )
            cp_id = int(cur.lastrowid or 0)
            self._conn.commit()
            return CheckpointRow(
                id=cp_id,
                seq_from=next_from,
                seq_to=seq_to,
                last_hash=last_hash,
                ts=ts_val,
                key_id=signer.key_id,
                signature=signature,
            )
        except Exception:
            self._conn.rollback()
            raise

    async def create_checkpoint(
        self,
        signer: SigningKey,
        *,
        ts: str | None = None,
    ) -> CheckpointRow | None:
        """Async wrapper around :meth:`create_checkpoint_sync`."""
        async with self._write_lock:
            return self.create_checkpoint_sync(signer, ts=ts)

    def pending_checkpoint_count_sync(self) -> int:
        """Return count of evidence records appended since the latest checkpoint."""
        last_ev = self._conn.execute(
            "SELECT seq FROM evidence ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if last_ev is None:
            return 0
        last_cp = self._conn.execute(
            "SELECT seq_to FROM checkpoints ORDER BY id DESC LIMIT 1"
        ).fetchone()
        cp_to = int(last_cp[0]) if last_cp is not None else 0
        return max(0, int(last_ev[0]) - cp_to)

    def list_checkpoints(self) -> list[CheckpointRow]:
        """Return all stored checkpoints in ascending ID order."""
        rows = self._conn.execute(
            "SELECT id, seq_from, seq_to, last_hash, ts, key_id, signature "
            "FROM checkpoints ORDER BY id ASC"
        ).fetchall()
        return [_checkpoint_from_tuple(r) for r in rows]

    def tail(self, limit: int = 20, *, after_seq: int = 0) -> list[EvidenceRow]:
        """Return recent evidence records ordered by ascending ``seq``."""
        if after_seq > 0:
            rows = self._conn.execute(
                """
                SELECT seq, schema_version, prev_hash, record_hash, ts,
                       request_id, run_id, binding, identity, kind,
                       server, tool, args_hash, labels, findings,
                       decision, reason, rule_id, policy_version, mode,
                       would_deny, latency_ms
                FROM evidence
                WHERE seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (after_seq, limit),
            ).fetchall()
            return [_row_from_tuple(r) for r in rows]

        rows = self._conn.execute(
            """
            SELECT seq, schema_version, prev_hash, record_hash, ts,
                   request_id, run_id, binding, identity, kind,
                   server, tool, args_hash, labels, findings,
                   decision, reason, rule_id, policy_version, mode,
                   would_deny, latency_ms
            FROM evidence
            ORDER BY seq DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [_row_from_tuple(r) for r in reversed(rows)]

    def iter_export_lines(
        self,
        *,
        after_seq: int = 0,
        include_checkpoints: bool = False,
    ) -> Iterator[str]:
        """Yield canonical JSONL lines for evidence records (and optional checkpoints)."""
        cur = self._conn.execute(
            """
            SELECT seq, schema_version, prev_hash, record_hash, ts,
                   request_id, run_id, binding, identity, kind,
                   server, tool, args_hash, labels, findings,
                   decision, reason, rule_id, policy_version, mode,
                   would_deny, latency_ms
            FROM evidence
            WHERE seq > ?
            ORDER BY seq ASC
            """,
            (after_seq,),
        )
        for raw in cur:
            row = _row_from_tuple(raw)
            yield canonical_json(row.to_export_dict())

        if include_checkpoints:
            for cp in self.list_checkpoints():
                yield canonical_json(cp.to_export_dict())

    def iter_otlp_payload(
        self,
        *,
        after_seq: int = 0,
        service_name: str = "mcpgw",
    ) -> dict[str, Any]:
        """Build an OTLP/JSON ``ExportLogsServiceRequest`` envelope for SIEM export."""
        cur = self._conn.execute(
            """
            SELECT seq, schema_version, prev_hash, record_hash, ts,
                   request_id, run_id, binding, identity, kind,
                   server, tool, args_hash, labels, findings,
                   decision, reason, rule_id, policy_version, mode,
                   would_deny, latency_ms
            FROM evidence
            WHERE seq > ?
            ORDER BY seq ASC
            """,
            (after_seq,),
        )
        log_records = [_row_from_tuple(raw).to_otlp_log_record() for raw in cur]
        return {
            "resourceLogs": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": service_name}}
                        ]
                    },
                    "scopeLogs": [
                        {
                            "scope": {"name": "mcpgw.evidence", "version": __version__},
                            "logRecords": log_records,
                        }
                    ],
                }
            ]
        }

    def _read_prune_baseline(self) -> tuple[int, str]:
        """Return ``(pruned_through_seq, pruned_through_hash)`` recorded by prior pruning."""
        rows = dict(
            self._conn.execute(
                "SELECT key, value FROM evidence_meta "
                "WHERE key IN ('pruned_through_seq', 'pruned_through_hash')"
            ).fetchall()
        )
        raw_seq = rows.get("pruned_through_seq")
        raw_hash = rows.get("pruned_through_hash")
        if raw_seq is None or raw_hash is None:
            return 0, GENESIS_HASH
        return int(raw_seq), str(raw_hash)

    def prune_older_than(self, retention_days: int) -> int:
        """Delete a contiguous prefix older than ``retention_days`` while keeping chain integrity.

        Records ``(pruned_through_seq, pruned_through_hash)`` in ``evidence_meta`` atomically
        so ``verify_chain`` continues to validate all remaining rows and historical checkpoints.
        """
        if retention_days <= 0:
            raise ValueError("retention_days must be positive")
        now_dt = datetime.now(tz=UTC)
        cutoff = (now_dt - timedelta(days=retention_days)).isoformat()
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            # Keep at least the latest row so prev_hash continuity is preserved for new appends.
            latest = cur.execute("SELECT MAX(seq) FROM evidence").fetchone()
            max_seq = int(latest[0]) if latest and latest[0] is not None else 0
            if max_seq <= 1:
                self._conn.commit()
                return 0

            # Delete only a contiguous prefix so out-of-order timestamps cannot create holes.
            first_kept = cur.execute(
                "SELECT seq FROM evidence WHERE ts >= ? ORDER BY seq ASC LIMIT 1",
                (cutoff,),
            ).fetchone()
            keep_from_seq = min(int(first_kept[0]), max_seq) if first_kept is not None else max_seq

            prune_target = cur.execute(
                "SELECT seq, record_hash FROM evidence WHERE seq < ? ORDER BY seq DESC LIMIT 1",
                (keep_from_seq,),
            ).fetchone()
            if prune_target is None:
                self._conn.commit()
                return 0

            prune_seq = int(prune_target[0])
            prune_hash = str(prune_target[1])
            cur.execute(
                "INSERT OR REPLACE INTO evidence_meta (key, value) VALUES (?, ?)",
                ("pruned_through_seq", str(prune_seq)),
            )
            cur.execute(
                "INSERT OR REPLACE INTO evidence_meta (key, value) VALUES (?, ?)",
                ("pruned_through_hash", prune_hash),
            )
            cur.execute(
                "INSERT OR REPLACE INTO evidence_meta (key, value) VALUES (?, ?)",
                ("pruned_at", now_dt.isoformat()),
            )
            cur.execute("DELETE FROM evidence WHERE seq <= ?", (prune_seq,))
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount > 0 else 0
            self._conn.commit()
            return deleted
        except Exception:
            self._conn.rollback()
            raise

    def verify_chain(
        self,
        *,
        public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_checkpoints: bool = False,
    ) -> VerificationResult:
        """Verify hash chain integrity and (when provided) signed Ed25519 checkpoints."""
        rows = self._conn.execute(
            """
            SELECT seq, schema_version, prev_hash, record_hash, ts,
                   request_id, run_id, binding, identity, kind,
                   server, tool, args_hash, labels, findings,
                   decision, reason, rule_id, policy_version, mode,
                   would_deny, latency_ms
            FROM evidence
            ORDER BY seq ASC
            """
        ).fetchall()

        pruned_seq, pruned_hash = self._read_prune_baseline()
        issues: list[VerificationIssue] = []
        expected_seq = pruned_seq + 1
        expected_prev_hash = pruned_hash
        seq_to_hash: dict[int, str] = {}

        for raw in rows:
            row = _row_from_tuple(raw)
            if row.schema_version < 1 or row.schema_version > EVIDENCE_SCHEMA_VERSION:
                issues.append(
                    VerificationIssue(
                        seq=row.seq,
                        kind="unsupported_schema",
                        detail=f"Unsupported schema_version {row.schema_version} at seq {row.seq}",
                    )
                )
            if row.seq != expected_seq:
                issues.append(
                    VerificationIssue(
                        seq=row.seq,
                        kind="gap",
                        detail=f"Expected seq {expected_seq}, got {row.seq}",
                    )
                )
            if row.prev_hash != expected_prev_hash:
                issues.append(
                    VerificationIssue(
                        seq=row.seq,
                        kind="link_mismatch",
                        detail=(
                            f"prev_hash mismatch at seq {row.seq}: "
                            f"expected {expected_prev_hash[:12]}..., got {row.prev_hash[:12]}..."
                        ),
                    )
                )
            recomputed = compute_record_hash(row.prev_hash, row.payload_without_hashes())
            if recomputed != row.record_hash:
                issues.append(
                    VerificationIssue(
                        seq=row.seq,
                        kind="hash_mismatch",
                        detail=(
                            f"record_hash mismatch at seq {row.seq}: "
                            f"expected {recomputed[:12]}..., got {row.record_hash[:12]}..."
                        ),
                    )
                )
            seq_to_hash[row.seq] = row.record_hash
            expected_seq = row.seq + 1
            expected_prev_hash = row.record_hash

        checkpoints = self.list_checkpoints()
        last_verified: CheckpointRow | None = None

        if (public_keys is not None or require_checkpoints) and rows and not checkpoints:
            issues.append(
                VerificationIssue(
                    seq=int(_row_from_tuple(rows[-1]).seq),
                    kind="checkpoint_missing",
                    detail="No signed checkpoints found to verify against --pubkey.",
                )
            )

        expected_cp_from = 1
        for cp in checkpoints:
            cp_ok = True
            if cp.seq_from != expected_cp_from or cp.seq_to < cp.seq_from:
                issues.append(
                    VerificationIssue(
                        seq=cp.seq_from,
                        kind="checkpoint_gap",
                        detail=(
                            f"Checkpoint id={cp.id} expected seq_from={expected_cp_from}, "
                            f"got {cp.seq_from}..{cp.seq_to}"
                        ),
                    )
                )
                cp_ok = False
            expected_cp_from = cp.seq_to + 1

            actual_hash = seq_to_hash.get(cp.seq_to)
            if cp.seq_to > pruned_seq and actual_hash != cp.last_hash:
                issues.append(
                    VerificationIssue(
                        seq=cp.seq_to,
                        kind="checkpoint_hash_mismatch",
                        detail=(f"Checkpoint id={cp.id} last_hash mismatch at seq={cp.seq_to}"),
                    )
                )
                cp_ok = False

            if public_keys is not None:
                pub = public_keys.get(cp.key_id)
                if pub is None:
                    issues.append(
                        VerificationIssue(
                            seq=cp.seq_to,
                            kind="checkpoint_key_unknown",
                            detail=f"Unknown signing key_id '{cp.key_id}' on checkpoint id={cp.id}",
                        )
                    )
                    cp_ok = False
                elif not verify_checkpoint_signature(
                    pub,
                    seq_from=cp.seq_from,
                    seq_to=cp.seq_to,
                    last_hash=cp.last_hash,
                    ts=cp.ts,
                    key_id=cp.key_id,
                    signature=cp.signature,
                ):
                    issues.append(
                        VerificationIssue(
                            seq=cp.seq_to,
                            kind="checkpoint_signature_invalid",
                            detail=f"Invalid Ed25519 signature on checkpoint id={cp.id}",
                        )
                    )
                    cp_ok = False

            if cp_ok:
                last_verified = cp

        return VerificationResult(
            ok=len(issues) == 0,
            checked_count=len(rows),
            first_bad_seq=issues[0].seq if issues else None,
            issues=tuple(issues),
            checkpoint_count=len(checkpoints),
            last_verified_checkpoint=last_verified,
        )


def format_evidence_row(row: EvidenceRow) -> str:
    """Format an EvidenceRow concisely as JSON for CLI tail output."""
    return json.dumps(
        {
            "seq": row.seq,
            "ts": row.ts,
            "kind": row.kind,
            "identity": row.identity,
            "server": row.server,
            "tool": row.tool,
            "decision": row.decision,
            "reason": row.reason,
            "rule_id": row.rule_id,
            "would_deny": bool(row.would_deny),
            "mode": row.mode,
            "latency_ms": row.latency_ms,
        },
        separators=(",", ":"),
    )
