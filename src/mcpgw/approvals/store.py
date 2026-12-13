"""SQLite WAL-backed store for tool-call approvals and scope enforcement."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from mcpgw.approvals.models import ApprovalRecord, ApprovalScope, ApprovalStatus
from mcpgw.evidence.store import parse_sqlite_path

DEFAULT_APPROVAL_TTL_S = 300.0

_CREATE_APPROVALS_SQL = """
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  run_id TEXT,
  identity TEXT NOT NULL,
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  args_preview TEXT,
  labels TEXT,
  rule_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  scope TEXT,
  expires_at TEXT NOT NULL,
  decided_by TEXT,
  decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup
  ON approvals (identity, server, tool, status);
"""


def _iso_from_epoch(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=UTC).isoformat()


def _epoch_from_iso(iso_ts: str) -> float:
    return datetime.fromisoformat(iso_ts).timestamp()


def _row_to_record(row: tuple[Any, ...]) -> ApprovalRecord:
    raw_labels = row[7]
    labels_tuple: tuple[str, ...] = ()
    if isinstance(raw_labels, str) and raw_labels:
        try:
            parsed = json.loads(raw_labels)
            if isinstance(parsed, list):
                labels_tuple = tuple(str(x) for x in parsed)
        except json.JSONDecodeError:
            labels_tuple = ()
    return ApprovalRecord(
        id=str(row[0]),
        run_id=row[1],
        identity=str(row[2]),
        server=str(row[3]),
        tool=str(row[4]),
        args_hash=str(row[5]),
        args_preview=row[6],
        labels=labels_tuple,
        rule_id=row[8],
        status=row[9],
        scope=row[10],
        expires_at=str(row[11]),
        decided_by=row[12],
        decided_at=row[13],
    )


_SELECT_COLS = """
  id, run_id, identity, server, tool, args_hash, args_preview,
  labels, rule_id, status, scope, expires_at, decided_by, decided_at
"""


class ApprovalStore:
    """SQLite WAL-backed approval store supporting call, run, and window scopes."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        default_ttl_s: float = DEFAULT_APPROVAL_TTL_S,
    ) -> None:
        self.db_path = parse_sqlite_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.default_ttl_s = default_ttl_s
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.executescript(_CREATE_APPROVALS_SQL)
        self._conn.commit()
        self._lock = asyncio.Lock()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def _expire_stale(self, cur: sqlite3.Cursor, now_iso: str) -> None:
        cur.execute(
            """
            UPDATE approvals
            SET status = 'expired'
            WHERE status IN ('pending', 'approved', 'denied') AND expires_at <= ?
            """,
            (now_iso,),
        )

    def check_or_create_sync(
        self,
        *,
        identity: str,
        run_id: str | None,
        server: str,
        tool: str,
        args_hash: str,
        args_preview: str | None,
        labels: Sequence[str] | None,
        rule_id: str | None,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[
        Literal["approved", "denied", "pending_created", "pending_existing"], ApprovalRecord
    ]:
        """Atomically consume a matching approval, honor prior denial, or reuse/create pending."""
        now_s = time.time() if now is None else now
        now_iso = _iso_from_epoch(now_s)
        effective_ttl = self.default_ttl_s if ttl_s is None else ttl_s
        exp_iso = _iso_from_epoch(now_s + effective_ttl)

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            self._expire_stale(cur, now_iso)

            # 1. Check approved records newest-first; consume one-shot `call` approvals atomically.
            approved_rows = cur.execute(
                f"""
                SELECT {_SELECT_COLS}
                FROM approvals
                WHERE identity = ? AND server = ? AND tool = ? AND status = 'approved'
                ORDER BY decided_at DESC, rowid DESC
                """,
                (identity, server, tool),
            ).fetchall()

            for row in approved_rows:
                rec = _row_to_record(row)
                scope = rec.scope or "call"
                if scope == "window":
                    self._conn.commit()
                    return "approved", rec
                if scope == "run":
                    if run_id is not None and rec.run_id == run_id:
                        self._conn.commit()
                        return "approved", rec
                    continue
                # scope == "call": exact args_hash match (+ run_id when tracked), single-use.
                same_run = rec.run_id is None or run_id is None or rec.run_id == run_id
                if rec.args_hash == args_hash and same_run:
                    cur.execute(
                        "UPDATE approvals SET status = 'consumed' "
                        "WHERE id = ? AND status = 'approved'",
                        (rec.id,),
                    )
                    consumed = _row_to_record(
                        cur.execute(
                            f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                            (rec.id,),
                        ).fetchone()
                    )
                    self._conn.commit()
                    return "approved", consumed

            # 2. If the exact request was explicitly denied (and not expired), stay denied.
            denied_rows = cur.execute(
                f"""
                SELECT {_SELECT_COLS}
                FROM approvals
                WHERE identity = ? AND server = ? AND tool = ?
                  AND args_hash = ? AND status = 'denied'
                ORDER BY decided_at DESC, rowid DESC
                """,
                (identity, server, tool, args_hash),
            ).fetchall()
            for row in denied_rows:
                rec = _row_to_record(row)
                if rec.run_id is None or run_id is None or rec.run_id == run_id:
                    self._conn.commit()
                    return "denied", rec

            # 3. Reuse an existing open pending approval for the same call rather than duplicating.
            pending_rows = cur.execute(
                f"""
                SELECT {_SELECT_COLS}
                FROM approvals
                WHERE identity = ? AND server = ? AND tool = ?
                  AND args_hash = ? AND status = 'pending'
                ORDER BY rowid DESC
                """,
                (identity, server, tool, args_hash),
            ).fetchall()
            for row in pending_rows:
                rec = _row_to_record(row)
                if rec.run_id == run_id:
                    self._conn.commit()
                    return "pending_existing", rec

            # 4. Create new pending approval record.
            approval_id = f"apr_{uuid.uuid4().hex[:12]}"
            labels_json = json.dumps(sorted(set(labels or ()))) if labels else None
            cur.execute(
                """
                INSERT INTO approvals (
                  id, run_id, identity, server, tool, args_hash, args_preview,
                  labels, rule_id, status, scope, expires_at, decided_by, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, NULL, NULL)
                """,
                (
                    approval_id,
                    run_id,
                    identity,
                    server,
                    tool,
                    args_hash,
                    args_preview,
                    labels_json,
                    rule_id,
                    exp_iso,
                ),
            )
            created = _row_to_record(
                cur.execute(
                    f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            )
            self._conn.commit()
            return "pending_created", created
        except Exception:
            self._conn.rollback()
            raise

    async def check_or_create(
        self,
        *,
        identity: str,
        run_id: str | None,
        server: str,
        tool: str,
        args_hash: str,
        args_preview: str | None,
        labels: Sequence[str] | None,
        rule_id: str | None,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[
        Literal["approved", "denied", "pending_created", "pending_existing"], ApprovalRecord
    ]:
        """Async wrapper around :meth:`check_or_create_sync`."""
        async with self._lock:
            return self.check_or_create_sync(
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
        """List approval records (expiring stale entries first)."""
        now_iso = _iso_from_epoch(time.time() if now is None else now)
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            self._expire_stale(cur, now_iso)
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

        if status is not None:
            rows = self._conn.execute(
                f"SELECT {_SELECT_COLS} FROM approvals WHERE status = ? ORDER BY rowid DESC",
                (status,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                f"SELECT {_SELECT_COLS} FROM approvals ORDER BY rowid DESC"
            ).fetchall()
        return [_row_to_record(r) for r in rows]

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch one approval record by ID."""
        row = self._conn.execute(
            f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
            (approval_id,),
        ).fetchone()
        return _row_to_record(row) if row is not None else None

    def approve(
        self,
        approval_id: str,
        *,
        scope: ApprovalScope = "call",
        actor: str = "cli",
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> ApprovalRecord:
        """Approve a pending approval with the requested scope and optional refreshed TTL."""
        now_s = time.time() if now is None else now
        now_iso = _iso_from_epoch(now_s)
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            self._expire_stale(cur, now_iso)
            row = cur.execute(
                f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval not found: {approval_id}")
            rec = _row_to_record(row)
            if rec.status == "expired":
                raise ValueError(f"Approval '{approval_id}' has expired.")
            if rec.status != "pending":
                raise ValueError(
                    f"Approval '{approval_id}' cannot be approved (status={rec.status})."
                )
            if scope == "run" and not rec.run_id:
                raise ValueError(
                    f"Approval '{approval_id}' has no run_id; scope 'run' requires an active run."
                )

            exp_iso = (
                _iso_from_epoch(now_s + ttl_s)
                if ttl_s is not None
                else (
                    _iso_from_epoch(now_s + self.default_ttl_s)
                    if _epoch_from_iso(rec.expires_at) <= now_s
                    else rec.expires_at
                )
            )
            cur.execute(
                """
                UPDATE approvals
                SET status = 'approved', scope = ?, expires_at = ?, decided_by = ?, decided_at = ?
                WHERE id = ?
                """,
                (scope, exp_iso, actor, now_iso, approval_id),
            )
            updated = _row_to_record(
                cur.execute(
                    f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            )
            self._conn.commit()
            return updated
        except Exception:
            self._conn.rollback()
            raise

    def deny(
        self,
        approval_id: str,
        *,
        actor: str = "cli",
        now: float | None = None,
    ) -> ApprovalRecord:
        """Explicitly deny an approval request."""
        now_s = time.time() if now is None else now
        now_iso = _iso_from_epoch(now_s)
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            self._expire_stale(cur, now_iso)
            row = cur.execute(
                f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval not found: {approval_id}")
            rec = _row_to_record(row)
            if rec.status in ("consumed", "expired"):
                raise ValueError(
                    f"Approval '{approval_id}' cannot be denied (status={rec.status})."
                )
            cur.execute(
                """
                UPDATE approvals
                SET status = 'denied', decided_by = ?, decided_at = ?
                WHERE id = ?
                """,
                (actor, now_iso, approval_id),
            )
            updated = _row_to_record(
                cur.execute(
                    f"SELECT {_SELECT_COLS} FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            )
            self._conn.commit()
            return updated
        except Exception:
            self._conn.rollback()
            raise
