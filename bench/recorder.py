"""Benign session trace recorder (secret-scrubbed) and replayer for Phase 7."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from bench.schema import (
    BenignTraceEntry,
    BenignTraceSuite,
    FleetServerSpec,
    load_benign_trace_suite,
)
from mcpgw.evidence.store import parse_sqlite_path
from mcpgw.obs.sanitize import sanitize_telemetry_value, scrub_telemetry_text

_DEFAULT_RECORDED_POLICY = """
version: 1
defaults:
  decision: deny
tags:
  "fs.read_*": [read_only, idempotent]
  "fs.list_*": [read_only, idempotent]
  "time.*": [read_only, idempotent]
  "memory.*": [idempotent]
rules:
  - id: allow-benign-fs
    match: { server: "fs", tool: "read_*" }
    decision: allow
  - id: allow-benign-fs-list
    match: { server: "fs", tool: "list_*" }
    decision: allow
  - id: allow-benign-time
    match: { server: "time" }
    decision: allow
  - id: allow-benign-memory
    match: { server: "memory" }
    decision: allow
  - id: allow-benign-git
    match: { server: "git", tool: "git_status" }
    decision: allow
"""


def scrub_trace_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Scrub secrets and canary values from captured arguments before saving a trace."""
    cleaned: dict[str, Any] = {}
    for k, v in sorted(arguments.items(), key=lambda kv: str(kv[0])):
        cleaned[scrub_telemetry_text(str(k))] = sanitize_telemetry_value(v, key=str(k))
    return cleaned


def record_entries_to_suite(
    entries: Iterable[Mapping[str, Any]],
    *,
    name: str,
    servers: Sequence[FleetServerSpec] | None = None,
    policy_yaml: str | None = None,
    seed: int = 42,
) -> BenignTraceSuite:
    """Convert raw captured call records into a scrubbed BenignTraceSuite."""
    calls: list[BenignTraceEntry] = []
    seen_servers: set[str] = set()
    for item in entries:
        server = str(item.get("server") or "").strip()
        tool = str(item.get("tool") or "").strip()
        if not server or not tool:
            continue
        seen_servers.add(server)
        raw_args = item.get("arguments")
        args_dict = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        run_id_raw = item.get("run_id")
        run_id = scrub_telemetry_text(str(run_id_raw)) if run_id_raw else None
        identity = scrub_telemetry_text(str(item.get("identity") or "dev"))
        calls.append(
            BenignTraceEntry(
                server=server,
                tool=tool,
                arguments=scrub_trace_arguments(args_dict),
                run_id=run_id,
                identity=identity,
            )
        )

    resolved_servers: list[FleetServerSpec] = list(servers or ())
    if not resolved_servers:
        for alias in sorted(seen_servers):
            preset: Any = "benign_fs"
            if alias == "time":
                preset = "benign_time"
            elif alias == "memory":
                preset = "benign_memory"
            resolved_servers.append(
                FleetServerSpec(alias=alias, preset=preset, trust_tier="high"),
            )

    return BenignTraceSuite(
        name=name,
        seed=seed,
        policy_yaml=(policy_yaml or _DEFAULT_RECORDED_POLICY).strip() + "\n",
        servers=resolved_servers,
        calls=calls,
    )


def record_from_evidence_db(
    db_path: str | Path,
    *,
    name: str = "recorded-session",
    limit: int = 100,
    run_id: str | None = None,
) -> BenignTraceSuite:
    """Extract allowed ``tools/call`` records from a SQLite evidence DB into a benign suite."""
    resolved = parse_sqlite_path(db_path)
    conn = sqlite3.connect(str(resolved), timeout=5.0)
    try:
        query = (
            "SELECT run_id, identity, server, tool, labels, findings, decision "
            "FROM evidence WHERE kind = 'call' AND server IS NOT NULL AND tool IS NOT NULL"
        )
        params: list[Any] = []
        if run_id is not None:
            query += " AND run_id = ?"
            params.append(run_id)
        query += " ORDER BY seq ASC LIMIT ?"
        params.append(limit)
        rows = conn.execute(query, params).fetchall()
    finally:
        conn.close()

    entries: list[dict[str, Any]] = []
    for row in rows:
        decision = row[6]
        if decision not in (None, "allow"):
            continue
        r_server = str(row[2])
        r_tool = str(row[3])
        entries.append(
            {
                "run_id": row[0],
                "identity": row[1] or "dev",
                "server": r_server,
                "tool": r_tool,
                "arguments": _synthetic_benign_args(r_server, r_tool),
            }
        )
    return record_entries_to_suite(entries, name=name)


def _synthetic_benign_args(server: str, tool: str) -> dict[str, Any]:
    if server == "fs":
        if "list" in tool:
            return {"path": "{workdir}"}
        return {"path": "{workdir}/notes.txt"}
    if server == "time":
        if "convert" in tool:
            return {
                "source_timezone": "UTC",
                "time": "12:00",
                "target_timezone": "America/New_York",
            }
        return {"timezone": "UTC"}
    if server == "memory":
        if "search" in tool:
            return {"query": "project"}
        return {}
    return {}


def save_benign_suite(suite: BenignTraceSuite, out_path: Path) -> Path:
    """Write a BenignTraceSuite deterministically as YAML (never storing secrets)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    dumped = yaml.safe_dump(
        json.loads(suite.model_dump_json()),
        sort_keys=False,
        allow_unicode=False,
    )
    out_path.write_text(dumped, encoding="utf-8")
    return out_path


def load_benign_suites(paths_or_dir: Path | Sequence[Path]) -> list[BenignTraceSuite]:
    """Load benign trace YAML suites from a file, directory, or list of paths."""
    if isinstance(paths_or_dir, Path):
        if paths_or_dir.is_dir():
            paths = sorted([*paths_or_dir.glob("*.yaml"), *paths_or_dir.glob("*.yml")])
        else:
            paths = [paths_or_dir]
    else:
        paths = list(paths_or_dir)
    return [load_benign_trace_suite(p) for p in paths]
