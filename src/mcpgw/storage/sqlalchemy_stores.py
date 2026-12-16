"""SQLAlchemy-backed Postgres/multi-replica stores for evidence, pins, approvals, and runs."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import types
from sqlalchemy import (
    Boolean,
    Column,
    Engine,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    delete,
    event,
    func,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from mcpgw.approvals.models import ApprovalRecord, ApprovalScope, ApprovalStatus
from mcpgw.creds.store import build_sqlalchemy_url
from mcpgw.evidence.canonical import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    canonical_json,
    compute_record_hash,
)
from mcpgw.evidence.keys import SigningKey, verify_checkpoint_signature
from mcpgw.evidence.store import (
    CheckpointRow,
    EvidenceInput,
    EvidenceRow,
    VerificationIssue,
    VerificationResult,
)
from mcpgw.inspect.models import Severity
from mcpgw.pins.canonical import canonical_definition_json, diff_definitions, hash_definition
from mcpgw.pins.store import PinRecord, PinStatus, ReconcileResult
from mcpgw.provenance.fingerprint import (
    cap_fingerprints_for_budget,
    pack_fingerprints,
    unpack_fingerprints,
)
from mcpgw.provenance.models import (
    MAX_FINGERPRINTS_PER_RUN,
    FingerprintSet,
    RunProvenance,
)

_DEFAULT_IDLE_WINDOW_S = 900.0
_DEFAULT_RUN_TTL_S = 86_400.0

# Fixed 64-bit advisory lock key serializing global hash-chain evidence writes on Postgres.
_PG_EVIDENCE_LOCK_KEY = 70671001

_SA_META = MetaData()

_TOOL_PINS = Table(
    "tool_pins",
    _SA_META,
    Column("server", String, primary_key=True),
    Column("tool", String, primary_key=True),
    Column("definition_hash", String, nullable=False),
    Column("definition_json", Text, nullable=False),
    Column("pending_hash", String),
    Column("pending_json", Text),
    Column("status", String, nullable=False),
    Column("first_seen", String, nullable=False),
    Column("approved_by", String),
    Column("approved_at", String),
    Column("last_finding_severity", String),
)

_RUNS = Table(
    "runs",
    _SA_META,
    Column("run_id", String, primary_key=True),
    Column("identity", String, nullable=False),
    Column("binding", String, nullable=False),
    Column("started_at", String, nullable=False),
    Column("last_seen", String, nullable=False),
    Column("call_count", Integer, nullable=False, default=0),
)

_RUN_LABELS = Table(
    "run_labels",
    _SA_META,
    Column("run_id", String, ForeignKey("runs.run_id", ondelete="CASCADE"), nullable=False),
    Column("label", String, nullable=False),
    Column("source_server", String),
    Column("source_tool", String),
    Column("fingerprints", LargeBinary),
    Column("created_at", String, nullable=False),
)

_RUN_FRAGMENTS = Table(
    "run_fragments",
    _SA_META,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String, ForeignKey("runs.run_id", ondelete="CASCADE"), nullable=False),
    Column("fragment_json", Text, nullable=False),
    Column("created_at", String, nullable=False),
)

_APPROVALS = Table(
    "approvals",
    _SA_META,
    Column("id", String, primary_key=True),
    Column("run_id", String),
    Column("identity", String, nullable=False),
    Column("server", String, nullable=False),
    Column("tool", String, nullable=False),
    Column("args_hash", String, nullable=False),
    Column("args_preview", Text),
    Column("labels", Text),
    Column("rule_id", String),
    Column("status", String, nullable=False),
    Column("scope", String),
    Column("expires_at", String, nullable=False),
    Column("decided_by", String),
    Column("decided_at", String),
)

_EVIDENCE = Table(
    "evidence",
    _SA_META,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("schema_version", Integer, nullable=False, default=EVIDENCE_SCHEMA_VERSION),
    Column("prev_hash", String, nullable=False),
    Column("record_hash", String, nullable=False),
    Column("ts", String, nullable=False),
    Column("request_id", String),
    Column("run_id", String),
    Column("binding", String),
    Column("identity", String),
    Column("kind", String, nullable=False),
    Column("server", String),
    Column("tool", String),
    Column("args_hash", String),
    Column("labels", Text),
    Column("findings", Text),
    Column("decision", String),
    Column("reason", String),
    Column("rule_id", String),
    Column("policy_version", String),
    Column("mode", String),
    Column("would_deny", Integer, default=0),
    Column("latency_ms", Float),
    Column("meta_ok", Boolean, nullable=True),
)

_CHECKPOINTS = Table(
    "checkpoints",
    _SA_META,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("seq_from", Integer, nullable=False),
    Column("seq_to", Integer, nullable=False),
    Column("last_hash", String, nullable=False),
    Column("ts", String, nullable=False),
    Column("key_id", String, nullable=False),
    Column("signature", LargeBinary, nullable=False),
)


def create_gateway_engine(url: str | Path) -> Engine:
    """Create a configured SQLAlchemy Engine supporting SQLite WAL or Postgres."""
    sa_url = build_sqlalchemy_url(url)
    connect_args: dict[str, Any] = {}
    if sa_url.startswith("sqlite"):
        connect_args["timeout"] = 10.0
        connect_args["check_same_thread"] = False
    engine = create_engine(sa_url, future=True, pool_pre_ping=True, connect_args=connect_args)
    if sa_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.close()

    _SA_META.create_all(engine)
    return engine


def _acquire_evidence_lock(conn: Any, dialect_name: str) -> None:
    if dialect_name == "postgresql":
        conn.execute(text(f"SELECT pg_advisory_xact_lock({_PG_EVIDENCE_LOCK_KEY})"))
    elif dialect_name == "sqlite":
        conn.execute(text("BEGIN IMMEDIATE"))


class SqlAlchemyEvidenceStore:
    """Multi-replica SQLAlchemy EvidenceStore serialized by Postgres advisory locks / WAL."""

    def __init__(self, url: str | Path, *, engine: Engine | None = None) -> None:
        self._owns_engine = engine is None
        self._engine = engine or create_gateway_engine(url)
        self._write_lock = asyncio.Lock()

    def close(self) -> None:
        if self._owns_engine:
            self._engine.dispose()

    def ping(self) -> None:
        with self._engine.connect() as conn:
            conn.execute(text("SELECT 1")).fetchone()

    def schema_version(self) -> int:
        return EVIDENCE_SCHEMA_VERSION

    def _row_to_evidence(self, row: Any) -> EvidenceRow:
        return EvidenceRow(
            seq=int(row.seq),
            schema_version=int(row.schema_version),
            prev_hash=str(row.prev_hash),
            record_hash=str(row.record_hash),
            ts=str(row.ts),
            request_id=row.request_id,
            run_id=row.run_id,
            binding=row.binding,
            identity=row.identity,
            kind=str(row.kind),
            server=row.server,
            tool=row.tool,
            args_hash=row.args_hash,
            labels=row.labels,
            findings=row.findings,
            decision=row.decision,
            reason=row.reason,
            rule_id=row.rule_id,
            policy_version=row.policy_version,
            mode=row.mode,
            would_deny=int(row.would_deny or 0),
            latency_ms=float(row.latency_ms) if row.latency_ms is not None else None,
        )

    def _row_to_checkpoint(self, row: Any) -> CheckpointRow:
        return CheckpointRow(
            id=int(row.id),
            seq_from=int(row.seq_from),
            seq_to=int(row.seq_to),
            last_hash=str(row.last_hash),
            ts=str(row.ts),
            key_id=str(row.key_id),
            signature=bytes(row.signature),
        )

    def append_sync(self, entry: EvidenceInput) -> EvidenceRow:
        """Append one hash-chained evidence record under cluster-wide serialization."""
        ts = entry.ts or datetime.now(tz=UTC).isoformat()
        labels_json = canonical_json(list(entry.labels)) if entry.labels is not None else None
        findings_json = canonical_json(list(entry.findings)) if entry.findings is not None else None
        would_deny_int = 1 if entry.would_deny else 0
        latency_val = round(float(entry.latency_ms), 4) if entry.latency_ms is not None else None

        with self._engine.begin() as conn:
            _acquire_evidence_lock(conn, self._engine.dialect.name)
            last = conn.execute(
                select(_EVIDENCE.c.seq, _EVIDENCE.c.record_hash)
                .order_by(_EVIDENCE.c.seq.desc())
                .limit(1)
            ).fetchone()
            if last is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(last.seq) + 1
                prev_hash = str(last.record_hash)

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
            conn.execute(
                _EVIDENCE.insert().values(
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
            )
            row = conn.execute(select(_EVIDENCE).where(_EVIDENCE.c.seq == next_seq)).fetchone()
        return self._row_to_evidence(row)

    async def append(self, entry: EvidenceInput) -> EvidenceRow:
        async with self._write_lock:
            return await asyncio.to_thread(self.append_sync, entry)

    def pending_checkpoint_count_sync(self) -> int:
        with self._engine.connect() as conn:
            last_cp = conn.execute(
                select(func.coalesce(func.max(_CHECKPOINTS.c.seq_to), 0))
            ).scalar()
            max_seq = conn.execute(select(func.coalesce(func.max(_EVIDENCE.c.seq), 0))).scalar()
        return max(0, int(max_seq or 0) - int(last_cp or 0))

    def create_checkpoint_sync(
        self,
        signer: SigningKey,
        *,
        ts: str | None = None,
    ) -> CheckpointRow | None:
        cp_ts = ts or datetime.now(tz=UTC).isoformat()
        with self._engine.begin() as conn:
            _acquire_evidence_lock(conn, self._engine.dialect.name)
            last_cp_seq = int(
                conn.execute(select(func.coalesce(func.max(_CHECKPOINTS.c.seq_to), 0))).scalar()
                or 0
            )
            tip = conn.execute(
                select(_EVIDENCE.c.seq, _EVIDENCE.c.record_hash)
                .order_by(_EVIDENCE.c.seq.desc())
                .limit(1)
            ).fetchone()
            if tip is None or int(tip.seq) <= last_cp_seq:
                return None
            seq_from = last_cp_seq + 1
            seq_to = int(tip.seq)
            last_hash = str(tip.record_hash)
            sig = signer.sign_checkpoint(
                seq_from=seq_from,
                seq_to=seq_to,
                last_hash=last_hash,
                ts=cp_ts,
            )
            res = conn.execute(
                _CHECKPOINTS.insert().values(
                    seq_from=seq_from,
                    seq_to=seq_to,
                    last_hash=last_hash,
                    ts=cp_ts,
                    key_id=signer.key_id,
                    signature=sig,
                )
            )
            cp_id = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 1
            row = conn.execute(select(_CHECKPOINTS).where(_CHECKPOINTS.c.id == cp_id)).fetchone()
        return self._row_to_checkpoint(row)

    async def create_checkpoint(
        self,
        signer: SigningKey,
        *,
        ts: str | None = None,
    ) -> CheckpointRow | None:
        async with self._write_lock:
            return await asyncio.to_thread(self.create_checkpoint_sync, signer, ts=ts)

    def list_checkpoints(self) -> list[CheckpointRow]:
        with self._engine.connect() as conn:
            rows = conn.execute(select(_CHECKPOINTS).order_by(_CHECKPOINTS.c.id.asc())).fetchall()
        return [self._row_to_checkpoint(r) for r in rows]

    def tail(self, limit: int = 20) -> list[EvidenceRow]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(_EVIDENCE).order_by(_EVIDENCE.c.seq.desc()).limit(max(1, limit))
            ).fetchall()
        return [self._row_to_evidence(r) for r in reversed(rows)]

    def iter_export_lines(
        self,
        *,
        after_seq: int = 0,
        include_checkpoints: bool = False,
    ) -> Iterator[str]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(_EVIDENCE).where(_EVIDENCE.c.seq > after_seq).order_by(_EVIDENCE.c.seq.asc())
            ).fetchall()
        for raw in rows:
            yield canonical_json(self._row_to_evidence(raw).to_export_dict())
        if include_checkpoints:
            for cp in self.list_checkpoints():
                yield canonical_json(cp.to_export_dict())

    def verify_chain(
        self,
        *,
        public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_checkpoints: bool = False,
    ) -> VerificationResult:
        with self._engine.connect() as conn:
            rows = conn.execute(select(_EVIDENCE).order_by(_EVIDENCE.c.seq.asc())).fetchall()
            checkpoints = [
                self._row_to_checkpoint(r)
                for r in conn.execute(
                    select(_CHECKPOINTS).order_by(_CHECKPOINTS.c.id.asc())
                ).fetchall()
            ]

        issues: list[VerificationIssue] = []
        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        seq_to_hash: dict[int, str] = {}

        for raw in rows:
            row = self._row_to_evidence(raw)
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
                        detail=f"prev_hash mismatch at seq {row.seq}",
                    )
                )
            computed = compute_record_hash(row.prev_hash, row.payload_without_hashes())
            if row.record_hash != computed:
                issues.append(
                    VerificationIssue(
                        seq=row.seq,
                        kind="hash_mismatch",
                        detail=f"record_hash mismatch at seq {row.seq}",
                    )
                )
            seq_to_hash[row.seq] = row.record_hash
            expected_seq = row.seq + 1
            expected_prev_hash = row.record_hash

        last_verified_cp: CheckpointRow | None = None
        if require_checkpoints and rows and not checkpoints:
            issues.append(
                VerificationIssue(
                    seq=int(rows[-1].seq),
                    kind="checkpoint_missing",
                    detail="Checkpoints required, but none found",
                )
            )
        expected_cp_from = 1
        for cp in checkpoints:
            cp_bad = False
            if cp.seq_from != expected_cp_from or cp.seq_to < cp.seq_from:
                issues.append(
                    VerificationIssue(
                        seq=cp.seq_from,
                        kind="checkpoint_gap",
                        detail=f"Checkpoint id={cp.id} unexpected range {cp.seq_from}..{cp.seq_to}",
                    )
                )
                cp_bad = True
            actual_hash = seq_to_hash.get(cp.seq_to)
            if actual_hash != cp.last_hash:
                issues.append(
                    VerificationIssue(
                        seq=cp.seq_to,
                        kind="checkpoint_hash_mismatch",
                        detail=f"Checkpoint id={cp.id} last_hash mismatch at seq={cp.seq_to}",
                    )
                )
                cp_bad = True
            if public_keys is not None:
                pub = public_keys.get(cp.key_id)
                if pub is None:
                    issues.append(
                        VerificationIssue(
                            seq=cp.seq_to,
                            kind="checkpoint_key_unknown",
                            detail=(
                                f"Unknown checkpoint key_id '{cp.key_id}' at checkpoint id={cp.id}"
                            ),
                        )
                    )
                    cp_bad = True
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
                            detail=f"Invalid signature for checkpoint id={cp.id}",
                        )
                    )
                    cp_bad = True
            if not cp_bad and (public_keys is not None):
                last_verified_cp = cp
            expected_cp_from = cp.seq_to + 1

        first_bad = min((iss.seq for iss in issues), default=None)
        return VerificationResult(
            ok=not issues,
            checked_count=len(rows),
            first_bad_seq=first_bad,
            issues=tuple(issues),
            checkpoint_count=len(checkpoints),
            last_verified_checkpoint=last_verified_cp,
        )


class SqlAlchemyPinStore:
    """Multi-replica SQLAlchemy PinStore matching PinStore API."""

    def __init__(self, url: str | Path, *, engine: Engine | None = None) -> None:
        self._owns_engine = engine is None
        self._engine = engine or create_gateway_engine(url)

    def close(self) -> None:
        if self._owns_engine:
            self._engine.dispose()

    def _to_pin(self, r: Any) -> PinRecord:
        return PinRecord(
            server=str(r.server),
            tool=str(r.tool),
            definition_hash=str(r.definition_hash),
            definition_json=str(r.definition_json),
            pending_hash=r.pending_hash,
            pending_json=r.pending_json,
            status=r.status,
            first_seen=str(r.first_seen),
            approved_by=r.approved_by,
            approved_at=r.approved_at,
            last_finding_severity=r.last_finding_severity,
        )

    def get_pin(self, server: str, tool: str) -> PinRecord | None:
        with self._engine.connect() as conn:
            row = conn.execute(
                select(_TOOL_PINS).where(
                    _TOOL_PINS.c.server == server,
                    _TOOL_PINS.c.tool == tool,
                )
            ).fetchone()
        return self._to_pin(row) if row is not None else None

    def list_pins(self, *, status: PinStatus | None = None) -> list[PinRecord]:
        with self._engine.connect() as conn:
            stmt = select(_TOOL_PINS).order_by(_TOOL_PINS.c.server.asc(), _TOOL_PINS.c.tool.asc())
            if status is not None:
                stmt = stmt.where(_TOOL_PINS.c.status == status)
            rows = conn.execute(stmt).fetchall()
        return [self._to_pin(r) for r in rows]

    def _upsert_pin(self, conn: Any, values: dict[str, Any]) -> None:
        if self._engine.dialect.name == "sqlite":
            s = sqlite_insert(_TOOL_PINS).values(**values)
            s = s.on_conflict_do_update(
                index_elements=["server", "tool"],
                set_={k: v for k, v in values.items() if k not in ("server", "tool")},
            )
            conn.execute(s)
        elif self._engine.dialect.name == "postgresql":
            p = pg_insert(_TOOL_PINS).values(**values)
            p = p.on_conflict_do_update(
                index_elements=["server", "tool"],
                set_={k: v for k, v in values.items() if k not in ("server", "tool")},
            )
            conn.execute(p)
        else:
            conn.execute(
                delete(_TOOL_PINS).where(
                    _TOOL_PINS.c.server == values["server"],
                    _TOOL_PINS.c.tool == values["tool"],
                )
            )
            conn.execute(_TOOL_PINS.insert().values(**values))

    def reconcile(
        self,
        server: str,
        tool: types.Tool,
        *,
        first_seen_mode: Literal["tofu", "hold"] = "tofu",
        finding_severity: Severity | None = None,
        quarantine_severity: Severity | None = "high",
        force_quarantine: bool = False,
        ts: str | None = None,
    ) -> ReconcileResult:
        from mcpgw.inspect.models import severity_gte

        now_ts = ts or datetime.now(tz=UTC).isoformat()
        observed_json = canonical_definition_json(tool)
        observed_hash = hash_definition(tool)
        existing = self.get_pin(server, tool.name)

        if existing is None:
            flagged = (
                finding_severity is not None
                and quarantine_severity is not None
                and severity_gte(finding_severity, quarantine_severity)
            )
            should_quarantine = first_seen_mode == "hold" or flagged or force_quarantine
            status: PinStatus = "quarantined" if should_quarantine else "pinned"
            approved_by = None if should_quarantine else "tofu"
            approved_at = None if should_quarantine else now_ts
            vals = {
                "server": server,
                "tool": tool.name,
                "definition_hash": observed_hash,
                "definition_json": observed_json,
                "pending_hash": observed_hash if should_quarantine else None,
                "pending_json": observed_json if should_quarantine else None,
                "status": status,
                "first_seen": now_ts,
                "approved_by": approved_by,
                "approved_at": approved_at,
                "last_finding_severity": finding_severity,
            }
            with self._engine.begin() as conn:
                self._upsert_pin(conn, vals)
            rec = self.get_pin(server, tool.name)
            assert rec is not None
            return ReconcileResult(
                action="quarantined_new" if should_quarantine else "pinned_new",
                record=rec,
            )

        if existing.definition_hash == observed_hash:
            if existing.last_finding_severity != finding_severity:
                with self._engine.begin() as conn:
                    conn.execute(
                        update(_TOOL_PINS)
                        .where(_TOOL_PINS.c.server == server, _TOOL_PINS.c.tool == tool.name)
                        .values(last_finding_severity=finding_severity)
                    )
                existing = self.get_pin(server, tool.name) or existing
            return ReconcileResult(action="unchanged", record=existing)

        diff = diff_definitions(
            existing.definition_json, observed_json, label=f"{server}__{tool.name}"
        )
        with self._engine.begin() as conn:
            conn.execute(
                update(_TOOL_PINS)
                .where(_TOOL_PINS.c.server == server, _TOOL_PINS.c.tool == tool.name)
                .values(
                    pending_hash=observed_hash,
                    pending_json=observed_json,
                    status="quarantined",
                    last_finding_severity=finding_severity,
                )
            )
        rec = self.get_pin(server, tool.name)
        assert rec is not None
        return ReconcileResult(action="quarantined_changed", record=rec, diff_text=diff)

    def approve(
        self, server: str, tool: str, *, actor: str = "cli", ts: str | None = None
    ) -> PinRecord:
        existing = self.get_pin(server, tool)
        if existing is None:
            raise KeyError(f"Tool pin not found: {server}__{tool}")
        now_ts = ts or datetime.now(tz=UTC).isoformat()
        new_hash = existing.pending_hash or existing.definition_hash
        new_json = existing.pending_json or existing.definition_json
        with self._engine.begin() as conn:
            conn.execute(
                update(_TOOL_PINS)
                .where(_TOOL_PINS.c.server == server, _TOOL_PINS.c.tool == tool)
                .values(
                    definition_hash=new_hash,
                    definition_json=new_json,
                    pending_hash=None,
                    pending_json=None,
                    status="pinned",
                    approved_by=actor,
                    approved_at=now_ts,
                )
            )
        updated = self.get_pin(server, tool)
        assert updated is not None
        return updated

    def reject(
        self, server: str, tool: str, *, actor: str = "cli", ts: str | None = None
    ) -> PinRecord:
        existing = self.get_pin(server, tool)
        if existing is None:
            raise KeyError(f"Tool pin not found: {server}__{tool}")
        now_ts = ts or datetime.now(tz=UTC).isoformat()
        with self._engine.begin() as conn:
            conn.execute(
                update(_TOOL_PINS)
                .where(_TOOL_PINS.c.server == server, _TOOL_PINS.c.tool == tool)
                .values(status="rejected", approved_by=actor, approved_at=now_ts)
            )
        updated = self.get_pin(server, tool)
        assert updated is not None
        return updated


class SqlAlchemyApprovalStore:
    """Multi-replica SQLAlchemy ApprovalStore matching ApprovalStore API."""

    def __init__(
        self,
        url: str | Path,
        *,
        default_ttl_s: float = 300.0,
        engine: Engine | None = None,
    ) -> None:
        self._owns_engine = engine is None
        self._engine = engine or create_gateway_engine(url)
        self.default_ttl_s = default_ttl_s
        self._lock = asyncio.Lock()

    def close(self) -> None:
        if self._owns_engine:
            self._engine.dispose()

    def _row_to_record(self, r: Any) -> ApprovalRecord:
        labels_tuple: tuple[str, ...] = ()
        if isinstance(r.labels, str) and r.labels:
            try:
                parsed = json.loads(r.labels)
                if isinstance(parsed, list):
                    labels_tuple = tuple(str(x) for x in parsed)
            except json.JSONDecodeError:
                pass
        return ApprovalRecord(
            id=str(r.id),
            run_id=r.run_id,
            identity=str(r.identity),
            server=str(r.server),
            tool=str(r.tool),
            args_hash=str(r.args_hash),
            args_preview=r.args_preview,
            labels=labels_tuple,
            rule_id=r.rule_id,
            status=r.status,
            scope=r.scope,
            expires_at=str(r.expires_at),
            decided_by=r.decided_by,
            decided_at=r.decided_at,
        )

    def _expire_stale(self, conn: Any, now_iso: str) -> None:
        conn.execute(
            update(_APPROVALS)
            .where(
                _APPROVALS.c.status.in_(["pending", "approved"]), _APPROVALS.c.expires_at <= now_iso
            )
            .values(status="expired")
        )

    def check_or_create_sync(
        self,
        *,
        identity: str,
        run_id: str | None,
        server: str,
        tool: str,
        args_hash: str,
        args_preview: str | None = None,
        labels: Sequence[str] | None = None,
        rule_id: str | None = None,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[
        Literal["approved", "denied", "pending_created", "pending_existing"],
        ApprovalRecord,
    ]:
        now_s = time.time() if now is None else now
        now_iso = datetime.fromtimestamp(now_s, tz=UTC).isoformat()
        eff_ttl = ttl_s if ttl_s is not None else self.default_ttl_s
        exp_iso = datetime.fromtimestamp(now_s + eff_ttl, tz=UTC).isoformat()

        with self._engine.begin() as conn:
            self._expire_stale(conn, now_iso)
            approved = conn.execute(
                select(_APPROVALS)
                .where(
                    _APPROVALS.c.identity == identity,
                    _APPROVALS.c.server == server,
                    _APPROVALS.c.tool == tool,
                    _APPROVALS.c.status == "approved",
                    _APPROVALS.c.expires_at > now_iso,
                )
                .order_by(_APPROVALS.c.decided_at.desc())
            ).fetchall()
            for r in approved:
                rec = self._row_to_record(r)
                if rec.scope == "call" and rec.args_hash == args_hash:
                    conn.execute(
                        update(_APPROVALS)
                        .where(_APPROVALS.c.id == rec.id)
                        .values(status="consumed")
                    )
                    consumed = conn.execute(
                        select(_APPROVALS).where(_APPROVALS.c.id == rec.id)
                    ).fetchone()
                    return "approved", self._row_to_record(consumed)
                if rec.scope == "run" and run_id is not None and rec.run_id == run_id:
                    return "approved", rec
                if rec.scope == "window":
                    return "approved", rec

            denied = conn.execute(
                select(_APPROVALS)
                .where(
                    _APPROVALS.c.identity == identity,
                    _APPROVALS.c.server == server,
                    _APPROVALS.c.tool == tool,
                    _APPROVALS.c.args_hash == args_hash,
                    _APPROVALS.c.status == "denied",
                    _APPROVALS.c.expires_at > now_iso,
                )
                .limit(1)
            ).fetchone()
            if denied is not None:
                return "denied", self._row_to_record(denied)

            pending = conn.execute(
                select(_APPROVALS)
                .where(
                    _APPROVALS.c.identity == identity,
                    _APPROVALS.c.server == server,
                    _APPROVALS.c.tool == tool,
                    _APPROVALS.c.args_hash == args_hash,
                    _APPROVALS.c.status == "pending",
                    _APPROVALS.c.expires_at > now_iso,
                )
                .limit(1)
            ).fetchone()
            if pending is not None:
                return "pending_existing", self._row_to_record(pending)

            apr_id = f"apr_{uuid.uuid4().hex[:12]}"
            labels_json = json.dumps(list(labels), separators=(",", ":")) if labels else None
            conn.execute(
                _APPROVALS.insert().values(
                    id=apr_id,
                    run_id=run_id,
                    identity=identity,
                    server=server,
                    tool=tool,
                    args_hash=args_hash,
                    args_preview=args_preview,
                    labels=labels_json,
                    rule_id=rule_id,
                    status="pending",
                    scope=None,
                    expires_at=exp_iso,
                    decided_by=None,
                    decided_at=None,
                )
            )
            created = conn.execute(select(_APPROVALS).where(_APPROVALS.c.id == apr_id)).fetchone()
            return "pending_created", self._row_to_record(created)

    async def check_or_create(
        self,
        *,
        identity: str,
        run_id: str | None,
        server: str,
        tool: str,
        args_hash: str,
        args_preview: str | None = None,
        labels: Sequence[str] | None = None,
        rule_id: str | None = None,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[
        Literal["approved", "denied", "pending_created", "pending_existing"],
        ApprovalRecord,
    ]:
        async with self._lock:
            return await asyncio.to_thread(
                self.check_or_create_sync,
                identity=identity,
                run_id=run_id,
                server=server,
                tool=tool,
                args_hash=args_hash,
                args_preview=args_preview,
                labels=labels,
                rule_id=rule_id,
                ttl_s=ttl_s,
                now=now,
            )

    def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        now: float | None = None,
    ) -> list[ApprovalRecord]:
        now_iso = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC).isoformat()
        with self._engine.begin() as conn:
            self._expire_stale(conn, now_iso)
            stmt = select(_APPROVALS).order_by(_APPROVALS.c.expires_at.desc())
            if status is not None:
                stmt = stmt.where(_APPROVALS.c.status == status)
            rows = conn.execute(stmt).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._engine.connect() as conn:
            row = conn.execute(select(_APPROVALS).where(_APPROVALS.c.id == approval_id)).fetchone()
        return self._row_to_record(row) if row is not None else None

    def approve(
        self,
        approval_id: str,
        *,
        scope: ApprovalScope = "call",
        actor: str = "cli",
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> ApprovalRecord:
        now_s = time.time() if now is None else now
        now_iso = datetime.fromtimestamp(now_s, tz=UTC).isoformat()
        with self._engine.begin() as conn:
            self._expire_stale(conn, now_iso)
            row = conn.execute(select(_APPROVALS).where(_APPROVALS.c.id == approval_id)).fetchone()
            if row is None:
                raise KeyError(f"Approval not found: {approval_id}")
            new_exp = (
                datetime.fromtimestamp(now_s + ttl_s, tz=UTC).isoformat()
                if ttl_s is not None
                else max(
                    str(row.expires_at),
                    datetime.fromtimestamp(now_s + self.default_ttl_s, tz=UTC).isoformat(),
                )
            )
            conn.execute(
                update(_APPROVALS)
                .where(_APPROVALS.c.id == approval_id)
                .values(
                    status="approved",
                    scope=scope,
                    expires_at=new_exp,
                    decided_by=actor,
                    decided_at=now_iso,
                )
            )
            updated = conn.execute(
                select(_APPROVALS).where(_APPROVALS.c.id == approval_id)
            ).fetchone()
        return self._row_to_record(updated)

    def deny(
        self,
        approval_id: str,
        *,
        actor: str = "cli",
        now: float | None = None,
    ) -> ApprovalRecord:
        now_iso = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC).isoformat()
        with self._engine.begin() as conn:
            row = conn.execute(select(_APPROVALS).where(_APPROVALS.c.id == approval_id)).fetchone()
            if row is None:
                raise KeyError(f"Approval not found: {approval_id}")
            conn.execute(
                update(_APPROVALS)
                .where(_APPROVALS.c.id == approval_id)
                .values(status="denied", decided_by=actor, decided_at=now_iso)
            )
            updated = conn.execute(
                select(_APPROVALS).where(_APPROVALS.c.id == approval_id)
            ).fetchone()
        return self._row_to_record(updated)


class SqlAlchemyRunStore:
    """Multi-replica SQLAlchemy RunStore matching RunStore API."""

    def __init__(
        self,
        url: str | Path,
        *,
        idle_window_s: float = _DEFAULT_IDLE_WINDOW_S,
        ttl_s: float = _DEFAULT_RUN_TTL_S,
        max_fingerprints_per_run: int = MAX_FINGERPRINTS_PER_RUN,
        engine: Engine | None = None,
    ) -> None:
        self._owns_engine = engine is None
        self._engine = engine or create_gateway_engine(url)
        self.idle_window_s = idle_window_s
        self.ttl_s = ttl_s
        self.max_fingerprints_per_run = max_fingerprints_per_run
        self._lock = asyncio.Lock()

    def close(self) -> None:
        if self._owns_engine:
            self._engine.dispose()

    def ping(self) -> None:
        with self._engine.connect() as conn:
            conn.execute(text("SELECT 1")).fetchone()

    def resolve_run_sync(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        increment_call: bool = False,
        now: float | None = None,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        now_s = time.time() if now is None else now
        now_iso = datetime.fromtimestamp(now_s, tz=UTC).isoformat()
        eff_idle = idle_window_s if idle_window_s is not None else self.idle_window_s
        eff_ttl = ttl_s if ttl_s is not None else self.ttl_s
        exp_cutoff = datetime.fromtimestamp(now_s - eff_ttl, tz=UTC).isoformat()

        with self._engine.begin() as conn:
            conn.execute(delete(_RUNS).where(_RUNS.c.last_seen < exp_cutoff))
            if client_run_id is not None and client_run_id.strip():
                run_id = client_run_id.strip()
                binding: Literal["strong", "medium", "weak"] = (
                    "strong" if forced_binding == "strong" else "medium"
                )
                existing = conn.execute(select(_RUNS).where(_RUNS.c.run_id == run_id)).fetchone()
                if existing is None:
                    conn.execute(
                        _RUNS.insert().values(
                            run_id=run_id,
                            identity=identity,
                            binding=binding,
                            started_at=now_iso,
                            last_seen=now_iso,
                            call_count=1 if increment_call else 0,
                        )
                    )
                else:
                    new_count = int(existing.call_count) + (1 if increment_call else 0)
                    next_binding = (
                        "strong"
                        if binding == "strong" or existing.binding == "strong"
                        else existing.binding
                    )
                    conn.execute(
                        update(_RUNS)
                        .where(_RUNS.c.run_id == run_id)
                        .values(last_seen=now_iso, call_count=new_count, binding=next_binding)
                    )
                return run_id, binding

            latest = conn.execute(
                select(_RUNS)
                .where(_RUNS.c.identity == identity, _RUNS.c.binding == "weak")
                .order_by(_RUNS.c.last_seen.desc())
                .limit(1)
            ).fetchone()
            if latest is not None:
                last_seen_s = datetime.fromisoformat(str(latest.last_seen)).timestamp()
                if (now_s - last_seen_s) <= eff_idle:
                    run_id = str(latest.run_id)
                    new_count = int(latest.call_count) + (1 if increment_call else 0)
                    conn.execute(
                        update(_RUNS)
                        .where(_RUNS.c.run_id == run_id)
                        .values(last_seen=now_iso, call_count=new_count)
                    )
                    return run_id, "weak"

            weak_id = f"weak-{uuid.uuid4().hex[:16]}"
            conn.execute(
                _RUNS.insert().values(
                    run_id=weak_id,
                    identity=identity,
                    binding="weak",
                    started_at=now_iso,
                    last_seen=now_iso,
                    call_count=1 if increment_call else 0,
                )
            )
            return weak_id, "weak"

    async def resolve_run(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        increment_call: bool = False,
        now: float | None = None,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        async with self._lock:
            return await asyncio.to_thread(
                self.resolve_run_sync,
                identity,
                client_run_id=client_run_id,
                idle_window_s=idle_window_s,
                ttl_s=ttl_s,
                increment_call=increment_call,
                now=now,
                forced_binding=forced_binding,
            )

    def record_labels_sync(
        self,
        run_id: str,
        *,
        identity: str,
        binding: Literal["strong", "medium", "weak", "none"],
        labels: Sequence[str] | frozenset[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> None:
        if not labels:
            return
        now_iso = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC).isoformat()
        packed = pack_fingerprints(fingerprints) if fingerprints else None

        with self._engine.begin() as conn:
            exists = conn.execute(select(_RUNS.c.run_id).where(_RUNS.c.run_id == run_id)).fetchone()
            if exists is None:
                conn.execute(
                    _RUNS.insert().values(
                        run_id=run_id,
                        identity=identity,
                        binding=binding,
                        started_at=now_iso,
                        last_seen=now_iso,
                        call_count=0,
                    )
                )
            else:
                conn.execute(
                    update(_RUNS).where(_RUNS.c.run_id == run_id).values(last_seen=now_iso)
                )

            for idx, lbl in enumerate(sorted(set(labels))):
                conn.execute(
                    _RUN_LABELS.insert().values(
                        run_id=run_id,
                        label=lbl,
                        source_server=source_server,
                        source_tool=source_tool,
                        fingerprints=packed if idx == 0 else None,
                        created_at=now_iso,
                    )
                )

    async def record_labels(
        self,
        run_id: str,
        *,
        identity: str,
        binding: Literal["strong", "medium", "weak", "none"],
        labels: Sequence[str] | frozenset[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> None:
        async with self._lock:
            await asyncio.to_thread(
                self.record_labels_sync,
                run_id,
                identity=identity,
                binding=binding,
                labels=labels,
                source_server=source_server,
                source_tool=source_tool,
                fingerprints=fingerprints,
                now=now,
            )

    def get_run_provenance_sync(
        self,
        run_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> RunProvenance | None:
        now_s = time.time() if now is None else now
        eff_ttl = ttl_s if ttl_s is not None else self.ttl_s
        exp_cutoff = datetime.fromtimestamp(now_s - eff_ttl, tz=UTC).isoformat()

        with self._engine.begin() as conn:
            run_row = conn.execute(select(_RUNS).where(_RUNS.c.run_id == run_id)).fetchone()
            if run_row is None:
                return None
            if str(run_row.last_seen) < exp_cutoff:
                conn.execute(delete(_RUNS).where(_RUNS.c.run_id == run_id))
                return None
            lbl_rows = conn.execute(
                select(_RUN_LABELS.c.label, _RUN_LABELS.c.fingerprints).where(
                    _RUN_LABELS.c.run_id == run_id
                )
            ).fetchall()

        labels = frozenset(str(r.label) for r in lbl_rows)
        fp_set = FingerprintSet()
        for r in lbl_rows:
            if r.fingerprints is None:
                continue
            addition = unpack_fingerprints(bytes(r.fingerprints))
            capped = cap_fingerprints_for_budget(
                len(fp_set),
                addition,
                max_per_run=self.max_fingerprints_per_run,
            )
            fp_set = fp_set.union(capped)
        return RunProvenance(
            run_id=str(run_row.run_id),
            labels=labels,
            fingerprints=fp_set,
            call_count=int(run_row.call_count),
        )

    async def get_run_provenance(
        self,
        run_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> RunProvenance | None:
        return await asyncio.to_thread(
            self.get_run_provenance_sync,
            run_id,
            ttl_s=ttl_s,
            now=now,
        )

    def record_egress_fragment_sync(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
        now: float | None = None,
    ) -> None:
        if not fragment_json:
            return
        now_iso = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC).isoformat()
        with self._engine.begin() as conn:
            exists = conn.execute(select(_RUNS.c.run_id).where(_RUNS.c.run_id == run_id)).fetchone()
            if exists is None:
                conn.execute(
                    _RUNS.insert().values(
                        run_id=run_id,
                        identity="unknown",
                        binding="weak",
                        started_at=now_iso,
                        last_seen=now_iso,
                        call_count=0,
                    )
                )
            conn.execute(
                _RUN_FRAGMENTS.insert().values(
                    run_id=run_id,
                    fragment_json=fragment_json[:max_chars],
                    created_at=now_iso,
                )
            )
            keep_ids = [
                int(r.id)
                for r in conn.execute(
                    select(_RUN_FRAGMENTS.c.id)
                    .where(_RUN_FRAGMENTS.c.run_id == run_id)
                    .order_by(_RUN_FRAGMENTS.c.id.desc())
                    .limit(max(1, max_calls))
                ).fetchall()
            ]
            if keep_ids:
                conn.execute(
                    delete(_RUN_FRAGMENTS).where(
                        _RUN_FRAGMENTS.c.run_id == run_id,
                        _RUN_FRAGMENTS.c.id.notin_(keep_ids),
                    )
                )

    async def record_egress_fragment(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
        now: float | None = None,
    ) -> None:
        async with self._lock:
            await asyncio.to_thread(
                self.record_egress_fragment_sync,
                run_id,
                fragment_json,
                max_calls=max_calls,
                max_chars=max_chars,
                now=now,
            )

    def get_egress_fragments_sync(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        with self._engine.begin() as conn:
            rows = conn.execute(
                select(_RUN_FRAGMENTS.c.fragment_json)
                .where(_RUN_FRAGMENTS.c.run_id == run_id)
                .order_by(_RUN_FRAGMENTS.c.id.desc())
                .limit(max(1, max_calls))
            ).fetchall()
        return [str(r.fragment_json) for r in reversed(rows)]

    async def get_egress_fragments(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        return await asyncio.to_thread(
            self.get_egress_fragments_sync,
            run_id,
            max_calls=max_calls,
        )
