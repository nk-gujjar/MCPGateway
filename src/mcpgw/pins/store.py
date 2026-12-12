"""SQLite tool definition pin store and quarantine state machine."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from mcp import types

from mcpgw.evidence.store import parse_sqlite_path
from mcpgw.inspect.models import Severity, severity_gte
from mcpgw.pins.canonical import (
    canonical_definition_json,
    diff_definitions,
    hash_definition,
)

PinStatus = Literal["pinned", "quarantined", "rejected"]
ReconcileAction = Literal[
    "unchanged",
    "pinned_new",
    "quarantined_new",
    "quarantined_changed",
    "already_quarantined",
    "already_rejected",
]

_CREATE_TOOL_PINS_SQL = """
CREATE TABLE IF NOT EXISTS tool_pins (
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  definition_hash TEXT NOT NULL,
  definition_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pinned','quarantined','rejected')),
  first_seen TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  last_finding_severity TEXT,
  pending_hash TEXT,
  pending_json TEXT,
  PRIMARY KEY (server, tool)
);
"""


@dataclass(frozen=True)
class PinRecord:
    """Persisted tool pin state for ``(server, tool)``."""

    server: str
    tool: str
    definition_hash: str
    definition_json: str
    status: PinStatus
    first_seen: str
    approved_by: str | None
    approved_at: str | None
    last_finding_severity: str | None
    pending_hash: str | None = None
    pending_json: str | None = None


@dataclass(frozen=True)
class ReconcileResult:
    """Outcome of reconciling an upstream tool definition against the pin store."""

    action: ReconcileAction
    record: PinRecord
    diff_text: str | None = None


def _row_to_pin(row: tuple[Any, ...]) -> PinRecord:
    status_val = str(row[4])
    assert status_val in ("pinned", "quarantined", "rejected")
    return PinRecord(
        server=str(row[0]),
        tool=str(row[1]),
        definition_hash=str(row[2]),
        definition_json=str(row[3]),
        status=status_val,  # type: ignore[arg-type]
        first_seen=str(row[5]),
        approved_by=row[6],
        approved_at=row[7],
        last_finding_severity=row[8],
        pending_hash=row[9],
        pending_json=row[10],
    )


class PinStore:
    """SQLite-backed store tracking pinned, quarantined, and rejected tool definitions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = parse_sqlite_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(_CREATE_TOOL_PINS_SQL)
        self._ensure_pending_columns()
        self._conn.commit()

    def _ensure_pending_columns(self) -> None:
        cols = {row[1] for row in self._conn.execute("PRAGMA table_info(tool_pins)").fetchall()}
        if "pending_hash" not in cols:
            self._conn.execute("ALTER TABLE tool_pins ADD COLUMN pending_hash TEXT")
        if "pending_json" not in cols:
            self._conn.execute("ALTER TABLE tool_pins ADD COLUMN pending_json TEXT")

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def get_pin(self, server: str, tool: str) -> PinRecord | None:
        """Return the PinRecord for ``(server, tool)``, or None if unseen."""
        row = self._conn.execute(
            """
            SELECT server, tool, definition_hash, definition_json, status,
                   first_seen, approved_by, approved_at, last_finding_severity,
                   pending_hash, pending_json
            FROM tool_pins
            WHERE server = ? AND tool = ?
            """,
            (server, tool),
        ).fetchone()
        return _row_to_pin(row) if row is not None else None

    def list_pins(self, status: PinStatus | None = None) -> list[PinRecord]:
        """List all pins ordered by ``(server, tool)``, optionally filtered by status."""
        if status is not None:
            rows = self._conn.execute(
                """
                SELECT server, tool, definition_hash, definition_json, status,
                       first_seen, approved_by, approved_at, last_finding_severity,
                       pending_hash, pending_json
                FROM tool_pins
                WHERE status = ?
                ORDER BY server ASC, tool ASC
                """,
                (status,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT server, tool, definition_hash, definition_json, status,
                       first_seen, approved_by, approved_at, last_finding_severity,
                       pending_hash, pending_json
                FROM tool_pins
                ORDER BY server ASC, tool ASC
                """
            ).fetchall()
        return [_row_to_pin(r) for r in rows]

    def resolve_tool_identifier(self, identifier: str) -> tuple[str, str]:
        """Resolve ``server__tool``, ``server.tool``, or unique ``tool`` to ``(server, tool)``."""
        if "__" in identifier:
            server, tool = identifier.split("__", 1)
            if self.get_pin(server, tool) is not None:
                return server, tool
        if "." in identifier:
            server, tool = identifier.split(".", 1)
            if self.get_pin(server, tool) is not None:
                return server, tool

        matches = self._conn.execute(
            "SELECT server, tool FROM tool_pins WHERE tool = ? ORDER BY server ASC",
            (identifier,),
        ).fetchall()
        if len(matches) == 1:
            return str(matches[0][0]), str(matches[0][1])
        if len(matches) > 1:
            names = ", ".join(f"{r[0]}__{r[1]}" for r in matches)
            raise ValueError(f"Ambiguous tool name '{identifier}'; specify one of: {names}")
        raise KeyError(f"No pin record found for '{identifier}'")

    def reconcile(
        self,
        server: str,
        tool: types.Tool | Mapping[str, Any],
        *,
        first_seen_mode: Literal["tofu", "hold"] = "tofu",
        finding_severity: Severity | None = None,
        quarantine_severity: Severity | None = "high",
        force_quarantine: bool = False,
    ) -> ReconcileResult:
        """Reconcile an observed tool definition against the SQLite pin store."""
        tool_name = tool.name if isinstance(tool, types.Tool) else str(tool.get("name", ""))
        new_json = canonical_definition_json(tool)
        new_hash = hash_definition(tool)
        now_ts = datetime.now(tz=UTC).isoformat()
        existing = self.get_pin(server, tool_name)

        if existing is None:
            should_quarantine = (
                force_quarantine
                or first_seen_mode == "hold"
                or (
                    quarantine_severity is not None
                    and severity_gte(finding_severity, quarantine_severity)
                )
            )
            status: PinStatus = "quarantined" if should_quarantine else "pinned"
            approved_by = None if should_quarantine else "tofu"
            approved_at = None if should_quarantine else now_ts
            self._conn.execute(
                """
                INSERT INTO tool_pins (
                  server, tool, definition_hash, definition_json, status,
                  first_seen, approved_by, approved_at, last_finding_severity,
                  pending_hash, pending_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    server,
                    tool_name,
                    new_hash,
                    new_json,
                    status,
                    now_ts,
                    approved_by,
                    approved_at,
                    finding_severity,
                ),
            )
            self._conn.commit()
            created = self.get_pin(server, tool_name)
            assert created is not None
            action: ReconcileAction = "quarantined_new" if should_quarantine else "pinned_new"
            return ReconcileResult(action=action, record=created)

        if existing.status == "rejected":
            if new_hash != existing.definition_hash and new_hash != existing.pending_hash:
                self._conn.execute(
                    """
                    UPDATE tool_pins
                    SET pending_hash = ?, pending_json = ?, last_finding_severity = ?
                    WHERE server = ? AND tool = ?
                    """,
                    (new_hash, new_json, finding_severity, server, tool_name),
                )
                self._conn.commit()
            latest = self.get_pin(server, tool_name)
            assert latest is not None
            return ReconcileResult(action="already_rejected", record=latest)

        if existing.status == "quarantined":
            if new_hash != existing.definition_hash and new_hash != existing.pending_hash:
                self._conn.execute(
                    """
                    UPDATE tool_pins
                    SET pending_hash = ?, pending_json = ?, last_finding_severity = ?
                    WHERE server = ? AND tool = ?
                    """,
                    (new_hash, new_json, finding_severity, server, tool_name),
                )
                self._conn.commit()
            elif finding_severity != existing.last_finding_severity:
                self._conn.execute(
                    "UPDATE tool_pins SET last_finding_severity = ? WHERE server = ? AND tool = ?",
                    (finding_severity, server, tool_name),
                )
                self._conn.commit()
            latest = self.get_pin(server, tool_name)
            assert latest is not None
            return ReconcileResult(action="already_quarantined", record=latest)

        # Currently pinned: check for hash drift (rug pull).
        if new_hash == existing.definition_hash:
            if finding_severity != existing.last_finding_severity:
                self._conn.execute(
                    "UPDATE tool_pins SET last_finding_severity = ? WHERE server = ? AND tool = ?",
                    (finding_severity, server, tool_name),
                )
                self._conn.commit()
                existing = self.get_pin(server, tool_name) or existing
            return ReconcileResult(action="unchanged", record=existing)

        diff_text = diff_definitions(
            existing.definition_json,
            new_json,
            label=f"{server}__{tool_name}",
        )
        self._conn.execute(
            """
            UPDATE tool_pins
            SET status = 'quarantined',
                pending_hash = ?,
                pending_json = ?,
                last_finding_severity = ?
            WHERE server = ? AND tool = ?
            """,
            (new_hash, new_json, finding_severity, server, tool_name),
        )
        self._conn.commit()
        updated = self.get_pin(server, tool_name)
        assert updated is not None
        return ReconcileResult(action="quarantined_changed", record=updated, diff_text=diff_text)

    def diff_pin(self, server: str, tool: str) -> str:
        """Return a human-readable diff for a quarantined/changed pin."""
        rec = self.get_pin(server, tool)
        if rec is None:
            raise KeyError(f"No pin record found for '{server}__{tool}'")
        if rec.pending_json is None:
            return (
                f"{server}__{tool} ({rec.status}, hash={rec.definition_hash[:12]}): "
                "no pending changes."
            )
        return diff_definitions(
            rec.definition_json,
            rec.pending_json,
            label=f"{server}__{tool}",
        )

    def approve(self, server: str, tool: str, *, actor: str = "cli") -> PinRecord:
        """Approve a pinned/quarantined/rejected tool, promoting any pending definition."""
        rec = self.get_pin(server, tool)
        if rec is None:
            raise KeyError(f"No pin record found for '{server}__{tool}'")
        now_ts = datetime.now(tz=UTC).isoformat()
        target_hash = rec.pending_hash or rec.definition_hash
        target_json = rec.pending_json or rec.definition_json
        self._conn.execute(
            """
            UPDATE tool_pins
            SET definition_hash = ?,
                definition_json = ?,
                status = 'pinned',
                approved_by = ?,
                approved_at = ?,
                pending_hash = NULL,
                pending_json = NULL
            WHERE server = ? AND tool = ?
            """,
            (target_hash, target_json, actor, now_ts, server, tool),
        )
        self._conn.commit()
        updated = self.get_pin(server, tool)
        assert updated is not None
        return updated

    def reject(self, server: str, tool: str, *, actor: str = "cli") -> PinRecord:
        """Mark a tool definition as rejected."""
        rec = self.get_pin(server, tool)
        if rec is None:
            raise KeyError(f"No pin record found for '{server}__{tool}'")
        now_ts = datetime.now(tz=UTC).isoformat()
        self._conn.execute(
            """
            UPDATE tool_pins
            SET status = 'rejected',
                approved_by = ?,
                approved_at = ?
            WHERE server = ? AND tool = ?
            """,
            (actor, now_ts, server, tool),
        )
        self._conn.commit()
        updated = self.get_pin(server, tool)
        assert updated is not None
        return updated
