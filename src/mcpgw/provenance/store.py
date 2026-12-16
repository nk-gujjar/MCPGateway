"""SQLite WAL-backed run-scoped provenance store with TTL and fingerprint caps."""

from __future__ import annotations

import asyncio
import sqlite3
import time
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from mcpgw.evidence.store import parse_sqlite_path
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

_CREATE_RUNS_SQL = """
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  identity TEXT NOT NULL,
  binding TEXT NOT NULL,
  started_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  call_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_runs_identity_binding
  ON runs (identity, binding, last_seen);
"""

_CREATE_RUN_LABELS_SQL = """
CREATE TABLE IF NOT EXISTS run_labels (
  run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  source_server TEXT,
  source_tool TEXT,
  fingerprints BLOB,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_run_labels_run_id
  ON run_labels (run_id);
CREATE TABLE IF NOT EXISTS run_fragments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  fragment_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_run_fragments_run_id
  ON run_fragments (run_id, id);
"""


def _iso_from_epoch(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=UTC).isoformat()


def _epoch_from_iso(iso_ts: str) -> float:
    return datetime.fromisoformat(iso_ts).timestamp()


class RunStore:
    """Persistent SQLite WAL store for active runs, labels, and capped fingerprints."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        idle_window_s: float = 900.0,
        ttl_s: float = 86_400.0,
        max_fingerprints_per_run: int = MAX_FINGERPRINTS_PER_RUN,
    ) -> None:
        self.db_path = parse_sqlite_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.idle_window_s = idle_window_s
        self.ttl_s = ttl_s
        self.max_fingerprints_per_run = max_fingerprints_per_run
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(_CREATE_RUNS_SQL + _CREATE_RUN_LABELS_SQL)
        self._conn.commit()
        self._lock = asyncio.Lock()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def purge_expired_sync(self, *, ttl_s: float | None = None, now: float | None = None) -> int:
        """Delete runs older than ``ttl_s`` (cascading to ``run_labels``)."""
        effective_ttl = self.ttl_s if ttl_s is None else ttl_s
        if effective_ttl <= 0:
            return 0
        now_s = time.time() if now is None else now
        cutoff_iso = _iso_from_epoch(now_s - effective_ttl)
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute("DELETE FROM runs WHERE last_seen < ?", (cutoff_iso,))
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount > 0 else 0
            self._conn.commit()
            return deleted
        except Exception:
            self._conn.rollback()
            raise

    def resolve_run_sync(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        now: float | None = None,
        increment_call: bool = True,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        """Resolve strong, client-supplied (medium), or idle-window (weak) run ID."""
        now_s = time.time() if now is None else now
        now_iso = _iso_from_epoch(now_s)
        window = self.idle_window_s if idle_window_s is None else idle_window_s
        effective_ttl = self.ttl_s if ttl_s is None else ttl_s
        cutoff_ttl_iso = _iso_from_epoch(now_s - effective_ttl) if effective_ttl > 0 else None

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            if cutoff_ttl_iso is not None:
                cur.execute("DELETE FROM runs WHERE last_seen < ?", (cutoff_ttl_iso,))

            if client_run_id is not None:
                clean_id = client_run_id.strip()
                if clean_id:
                    existing = cur.execute(
                        "SELECT identity, call_count FROM runs WHERE run_id = ?",
                        (clean_id,),
                    ).fetchone()
                    if existing is not None and str(existing[0]) != identity:
                        # Isolate collisions across distinct authenticated identities.
                        scoped_id = f"{identity}:{clean_id}"
                    else:
                        scoped_id = clean_id

                    binding_val: Literal["strong", "medium"] = (
                        "strong" if forced_binding == "strong" else "medium"
                    )
                    existing_scoped = cur.execute(
                        "SELECT binding, call_count FROM runs WHERE run_id = ?",
                        (scoped_id,),
                    ).fetchone()
                    if existing_scoped is None:
                        cur.execute(
                            """
                            INSERT INTO runs (
                              run_id, identity, binding, started_at, last_seen, call_count
                            ) VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                scoped_id,
                                identity,
                                binding_val,
                                now_iso,
                                now_iso,
                                1 if increment_call else 0,
                            ),
                        )
                    else:
                        prev_b = str(existing_scoped[0])
                        next_b = (
                            "strong" if binding_val == "strong" or prev_b == "strong" else prev_b
                        )
                        next_calls = int(existing_scoped[1]) + (1 if increment_call else 0)
                        cur.execute(
                            "UPDATE runs SET last_seen = ?, call_count = ?, binding = ? "
                            "WHERE run_id = ?",
                            (now_iso, next_calls, next_b, scoped_id),
                        )
                    self._conn.commit()
                    return scoped_id, binding_val

            row = cur.execute(
                """
                SELECT run_id, last_seen, call_count
                FROM runs
                WHERE identity = ? AND binding = 'weak'
                ORDER BY last_seen DESC
                LIMIT 1
                """,
                (identity,),
            ).fetchone()
            if row is not None:
                cand_id = str(row[0])
                last_seen_s = _epoch_from_iso(str(row[1]))
                if (now_s - last_seen_s) <= window:
                    next_calls = int(row[2]) + (1 if increment_call else 0)
                    cur.execute(
                        "UPDATE runs SET last_seen = ?, call_count = ? WHERE run_id = ?",
                        (now_iso, next_calls, cand_id),
                    )
                    self._conn.commit()
                    return cand_id, "weak"

            derived_id = f"weak-{uuid.uuid4().hex[:16]}"
            cur.execute(
                """
                INSERT INTO runs (
                  run_id, identity, binding, started_at, last_seen, call_count
                ) VALUES (?, ?, 'weak', ?, ?, ?)
                """,
                (derived_id, identity, now_iso, now_iso, 1 if increment_call else 0),
            )
            self._conn.commit()
            return derived_id, "weak"
        except Exception:
            self._conn.rollback()
            raise

    async def resolve_run(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        now: float | None = None,
        increment_call: bool = True,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        """Async wrapper around :meth:`resolve_run_sync`."""
        async with self._lock:
            return self.resolve_run_sync(
                identity,
                client_run_id=client_run_id,
                idle_window_s=idle_window_s,
                ttl_s=ttl_s,
                now=now,
                increment_call=increment_call,
                forced_binding=forced_binding,
            )

    def record_labels_sync(
        self,
        run_id: str,
        *,
        identity: str = "unknown",
        binding: str = "weak",
        labels: Iterable[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> int:
        """Persist labels and capped one-way fingerprints for ``run_id``."""
        unique_labels = sorted({lbl.strip() for lbl in labels if lbl.strip()})
        fp = fingerprints if fingerprints is not None else FingerprintSet()
        if not unique_labels and not fp:
            return 0

        now_s = time.time() if now is None else now
        now_iso = _iso_from_epoch(now_s)

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            run_row = cur.execute(
                "SELECT 1 FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if run_row is None:
                cur.execute(
                    """
                    INSERT INTO runs (
                      run_id, identity, binding, started_at, last_seen, call_count
                    ) VALUES (?, ?, ?, ?, ?, 0)
                    """,
                    (run_id, identity, binding, now_iso, now_iso),
                )

            existing_blobs = cur.execute(
                "SELECT fingerprints FROM run_labels WHERE run_id = ? AND fingerprints IS NOT NULL",
                (run_id,),
            ).fetchall()
            existing_shingles: set[bytes] = set()
            existing_tokens: set[bytes] = set()
            for (blob,) in existing_blobs:
                if isinstance(blob, bytes | bytearray):
                    parsed = unpack_fingerprints(bytes(blob))
                    existing_shingles.update(parsed.shingles)
                    existing_tokens.update(parsed.tokens)

            existing_total = len(existing_shingles) + len(existing_tokens)
            # Avoid storing duplicate hashes across repeated reads in the same run.
            novel_fp = FingerprintSet(
                shingles=fp.shingles - existing_shingles,
                tokens=fp.tokens - existing_tokens,
            )
            trimmed_fp = cap_fingerprints_for_budget(
                existing_total,
                novel_fp,
                max_per_run=self.max_fingerprints_per_run,
            )
            packed_blob: bytes | None = pack_fingerprints(trimmed_fp) if trimmed_fp else None

            labels_to_write = unique_labels if unique_labels else ["_fingerprints"]
            inserted = 0
            for idx, lbl in enumerate(labels_to_write):
                blob_for_row = packed_blob if idx == 0 else None
                cur.execute(
                    """
                    INSERT INTO run_labels (
                      run_id, label, source_server, source_tool, fingerprints, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (run_id, lbl, source_server, source_tool, blob_for_row, now_iso),
                )
                inserted += 1

            self._conn.commit()
            return inserted
        except Exception:
            self._conn.rollback()
            raise

    async def record_labels(
        self,
        run_id: str,
        *,
        identity: str = "unknown",
        binding: str = "weak",
        labels: Iterable[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> int:
        """Async wrapper around :meth:`record_labels_sync`."""
        async with self._lock:
            return self.record_labels_sync(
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
    ) -> RunProvenance:
        """Load non-expired labels and fingerprints for ``run_id``."""
        run_row = self._conn.execute(
            "SELECT last_seen, call_count FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if run_row is None:
            return RunProvenance(run_id=run_id)

        now_s = time.time() if now is None else now
        effective_ttl = self.ttl_s if ttl_s is None else ttl_s
        last_seen_s = _epoch_from_iso(str(run_row[0]))
        if effective_ttl > 0 and (now_s - last_seen_s) > effective_ttl:
            return RunProvenance(run_id=run_id, expired=True)

        rows = self._conn.execute(
            "SELECT label, fingerprints FROM run_labels WHERE run_id = ?",
            (run_id,),
        ).fetchall()
        labels: set[str] = set()
        shingles: set[bytes] = set()
        tokens: set[bytes] = set()
        for raw_label, raw_blob in rows:
            lbl = str(raw_label)
            if lbl != "_fingerprints":
                labels.add(lbl)
            if isinstance(raw_blob, bytes | bytearray):
                parsed = unpack_fingerprints(bytes(raw_blob))
                shingles.update(parsed.shingles)
                tokens.update(parsed.tokens)

        return RunProvenance(
            run_id=run_id,
            labels=frozenset(labels),
            fingerprints=FingerprintSet(shingles=frozenset(shingles), tokens=frozenset(tokens)),
            call_count=int(run_row[1]),
            expired=False,
        )

    async def get_run_provenance(
        self,
        run_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> RunProvenance:
        """Async wrapper around :meth:`get_run_provenance_sync`."""
        async with self._lock:
            return self.get_run_provenance_sync(run_id, ttl_s=ttl_s, now=now)

    def record_egress_fragment_sync(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
        now: float | None = None,
    ) -> None:
        """Append a bounded egress argument fragment for cross-call detection."""
        if not fragment_json:
            return
        now_iso = _iso_from_epoch(time.time() if now is None else now)
        trimmed = fragment_json[:max_chars]
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            exists = cur.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if exists is None:
                cur.execute(
                    "INSERT INTO runs (run_id, identity, binding, started_at, last_seen, "
                    "call_count) VALUES (?, 'unknown', 'weak', ?, ?, 0)",
                    (run_id, now_iso, now_iso),
                )
            cur.execute(
                "INSERT INTO run_fragments (run_id, fragment_json, created_at) VALUES (?, ?, ?)",
                (run_id, trimmed, now_iso),
            )
            cur.execute(
                """
                DELETE FROM run_fragments
                WHERE run_id = ? AND id NOT IN (
                  SELECT id FROM run_fragments WHERE run_id = ? ORDER BY id DESC LIMIT ?
                )
                """,
                (run_id, run_id, max(1, max_calls)),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    async def record_egress_fragment(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
        now: float | None = None,
    ) -> None:
        """Async wrapper around :meth:`record_egress_fragment_sync`."""
        async with self._lock:
            self.record_egress_fragment_sync(
                run_id,
                fragment_json,
                max_calls=max_calls,
                max_chars=max_chars,
                now=now,
            )

    def get_egress_fragments_sync(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        """Return recent egress argument fragments for ``run_id`` oldest-first."""
        rows = self._conn.execute(
            "SELECT fragment_json FROM run_fragments WHERE run_id = ? ORDER BY id DESC LIMIT ?",
            (run_id, max(1, max_calls)),
        ).fetchall()
        return [str(r[0]) for r in reversed(rows)]

    async def get_egress_fragments(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        """Async wrapper around :meth:`get_egress_fragments_sync`."""
        async with self._lock:
            return self.get_egress_fragments_sync(run_id, max_calls=max_calls)
