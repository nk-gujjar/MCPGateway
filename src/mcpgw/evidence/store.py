"""Append-only SQLite WAL hash-chained evidence log and chain verifier."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from mcpgw.evidence.canonical import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    canonical_json,
    compute_record_hash,
)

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


@dataclass(frozen=True)
class VerificationIssue:
    """Single chain integrity anomaly detected during verification."""

    seq: int
    kind: Literal["gap", "link_mismatch", "hash_mismatch"]
    detail: str


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying the hash chain in an evidence database."""

    ok: bool
    checked_count: int
    first_bad_seq: int | None
    issues: tuple[VerificationIssue, ...]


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


class EvidenceStore:
    """SQLite WAL-backed append-only evidence store with hash chaining."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = parse_sqlite_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(_CREATE_EVIDENCE_SQL)
        self._conn.commit()
        self._write_lock = asyncio.Lock()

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

    def verify_chain(self) -> VerificationResult:
        """Walk every row in ``seq`` order and detect gaps, link errors, and hash edits."""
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

        issues: list[VerificationIssue] = []
        expected_seq = 1
        expected_prev_hash = GENESIS_HASH

        for raw in rows:
            row = _row_from_tuple(raw)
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
            expected_seq = row.seq + 1
            expected_prev_hash = row.record_hash

        return VerificationResult(
            ok=len(issues) == 0,
            checked_count=len(rows),
            first_bad_seq=issues[0].seq if issues else None,
            issues=tuple(issues),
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
