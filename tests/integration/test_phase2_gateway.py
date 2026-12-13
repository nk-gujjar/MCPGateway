"""Integration tests for Phase 2 identity, policy enforcement, and evidence (P2-I-01..P2-I-07)."""

from __future__ import annotations

import asyncio
import sqlite3
import sys
from pathlib import Path
from typing import Any, Literal

import httpx2
import pytest
import yaml
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from mcpgw.evidence import EvidenceStore
from mcpgw.identity import generate_api_key
from tests.harness import REPO_ROOT, GatewayHarness


def _write_policy(tmp_path: Path, extra_rules: list[dict[str, Any]] | None = None) -> Path:
    pol_path = tmp_path / "policy.yaml"
    rules: list[dict[str, Any]] = [
        {
            "id": "allow-fs-reads",
            "match": {"group": "engineers", "server": "fs", "tool": "read_*"},
            "decision": "allow",
        },
        {
            "id": "deny-fs-writes",
            "match": {"server": "fs", "tool": "write_*"},
            "decision": "deny",
        },
        {
            "id": "ask-collide-list",
            "match": {"server": "collide", "tool": "list"},
            "decision": "ask",
        },
        {
            "id": "allow-collide-read",
            "match": {"group": "engineers", "server": "collide", "tool": "read_file"},
            "decision": "allow",
        },
    ]
    if extra_rules:
        rules = [*extra_rules, *rules]
    pol_path.write_text(
        yaml.safe_dump({"version": 1, "defaults": {"decision": "deny"}, "rules": rules}),
        encoding="utf-8",
    )
    return pol_path


def _write_gateway_cfg(
    tmp_path: Path,
    *,
    mode: Literal["off", "audit", "enforce"],
    policy_path: Path,
    db_path: Path,
    identities: list[dict[str, Any]],
) -> Path:
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": mode,
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(policy_path),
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
                        "alias": "collide",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
                        "trust_tier": "medium",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return cfg_path


def _first_text(res: types.CallToolResult) -> str:
    assert res.content
    first = res.content[0]
    assert isinstance(first, types.TextContent)
    return first.text


@pytest.mark.integration
async def test_p2_i_01_and_02_http_auth_rejected_and_secrets_never_logged(tmp_path: Path) -> None:
    """P2-I-01 & P2-I-02: Bad/missing API keys rejected without tool info; secrets never logged."""
    api_key, key_hash = generate_api_key("ci-agent")
    secret_part = api_key.rsplit("_", 1)[1]
    wrong_key = f"mcpgw_ci-agent_{'f' * 48}"
    wrong_secret = wrong_key.rsplit("_", 1)[1]

    policy_path = _write_policy(tmp_path)
    db_path = tmp_path / "evidence.db"
    cfg_path = _write_gateway_cfg(
        tmp_path,
        mode="enforce",
        policy_path=policy_path,
        db_path=db_path,
        identities=[
            {
                "id": "ci-agent",
                "groups": ["engineers"],
                "auth": {"type": "api_key", "key_hash": key_hash},
            }
        ],
    )

    async with GatewayHarness(
        cfg_path,
        transport="http",
        headers={"Authorization": f"Bearer {api_key}"},
    ) as gw:
        assert gw.url is not None
        # Valid bearer token works.
        res = await gw.call_tool("collide__read_file", {"path": "x"})
        assert not res.is_error

        # Missing Authorization header rejected with 401 and no tool names.
        async with httpx2.AsyncClient(trust_env=False) as raw:
            r_missing = await raw.post(
                gw.url,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers={"Accept": "application/json, text/event-stream"},
            )
            assert r_missing.status_code == 401
            for forbidden in ("collide", "read_file", "write_file", api_key, secret_part):
                assert forbidden not in r_missing.text

            # Wrong secret rejected via streamable_http_client and raw POST.
            r_wrong = await raw.post(
                gw.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "collide__read_file"},
                },
                headers={
                    "Authorization": f"Bearer {wrong_key}",
                    "Accept": "application/json, text/event-stream",
                },
            )
            assert r_wrong.status_code == 401
            for forbidden in (
                "collide",
                "read_file",
                wrong_key,
                wrong_secret,
                api_key,
                secret_part,
            ):
                assert forbidden not in r_wrong.text

            with pytest.raises((httpx2.HTTPStatusError, MCPError, BaseExceptionGroup)):
                async with (
                    httpx2.AsyncClient(
                        trust_env=False,
                        headers={"Authorization": f"Bearer {wrong_key}"},
                    ) as bad_client,
                    streamable_http_client(gw.url, http_client=bad_client) as (r, w),
                    ClientSession(r, w) as bad_session,
                ):
                    await bad_session.initialize()

    # Verify logs and SQLite DB contain zero raw keys/secrets and recorded deny.auth.
    all_logs = "\n".join(gw.logs)
    for secret in (api_key, secret_part, wrong_key, wrong_secret):
        assert secret not in all_logs

    conn = sqlite3.connect(str(db_path))
    rows = conn.execute("SELECT identity, decision, reason FROM evidence ORDER BY seq").fetchall()
    raw_dump = "\n".join(str(row) for row in conn.execute("SELECT * FROM evidence").fetchall())
    conn.close()

    for secret in (api_key, secret_part, wrong_key, wrong_secret):
        assert secret not in raw_dump
    assert ("anonymous", "deny", "deny.auth") in rows
    assert ("ci-agent", "allow", "allow.rule") in rows


@pytest.mark.integration
async def test_p2_i_03_stdio_identity_from_config(tmp_path: Path) -> None:
    """P2-I-03: stdio identity comes from gateway.yaml auth.type: stdio_config."""
    policy_path = _write_policy(tmp_path)
    db_path = tmp_path / "evidence.db"
    cfg_path = _write_gateway_cfg(
        tmp_path,
        mode="enforce",
        policy_path=policy_path,
        db_path=db_path,
        identities=[
            {
                "id": "local-dev",
                "groups": ["engineers"],
                "auth": {"type": "stdio_config"},
            }
        ],
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        res = await gw.call_tool("collide__read_file", {"path": "x"})
        assert _first_text(res) == "collide:read_file"

    store = EvidenceStore(db_path)
    try:
        rows = [r for r in store.tail(50) if r.kind == "call"]
        assert len(rows) == 1
        assert rows[0].identity == "local-dev"
        assert rows[0].decision == "allow"
        assert store.verify_chain().ok
    finally:
        store.close()


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p2_i_04_denied_tools_filtered_and_rejected_on_direct_call(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P2-I-04 & P2-I-06: Denied/unmatched tools absent from tools/list and denied on call."""
    api_key, key_hash = generate_api_key("eng-1")
    policy_path = _write_policy(tmp_path)
    db_path = tmp_path / "evidence.db"
    cfg_path = _write_gateway_cfg(
        tmp_path,
        mode="enforce",
        policy_path=policy_path,
        db_path=db_path,
        identities=[
            {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}},
            {
                "id": "eng-1",
                "groups": ["engineers"],
                "auth": {"type": "api_key", "key_hash": key_hash},
            },
        ],
    )

    notes_path = str(REPO_ROOT / "testfleet" / "sandbox" / "notes.txt")
    headers = {"Authorization": f"Bearer {api_key}"} if transport == "http" else None

    async with GatewayHarness(cfg_path, transport=transport, headers=headers) as gw:
        listed_names = {t.name for t in await gw.list_tools()}
        assert "fs__read_file" in listed_names
        assert "collide__read_file" in listed_names
        assert "fs__write_file" not in listed_names
        assert "collide__list" in listed_names
        assert "collide__search" not in listed_names

        # Allowed call
        r_allow = await gw.call_tool("fs__read_file", {"path": notes_path})
        assert not r_allow.is_error

        # Direct call to denied write tool
        r_deny = await gw.call_tool(
            "fs__write_file", {"path": str(tmp_path / "x.txt"), "content": "hi"}
        )
        assert r_deny.is_error
        assert "deny.rule" in _first_text(r_deny)
        assert "deny-fs-writes" in _first_text(r_deny)

        # Direct call to ask rule creates a pending approval and returns approval prompt
        r_ask = await gw.call_tool("collide__list", {"dir": "."})
        assert r_ask.is_error
        assert "ask.rule" in _first_text(r_ask)
        assert "approval required" in _first_text(r_ask)

    store = EvidenceStore(db_path)
    try:
        rows = [r for r in store.tail(50) if r.kind == "call"]
        assert len(rows) == 3
        assert rows[0].decision == "allow"
        assert rows[1].decision == "deny" and rows[1].reason == "deny.rule"
        assert rows[2].decision == "ask" and rows[2].reason == "ask.rule"
        assert rows[2].findings is not None and "approval_required:" in rows[2].findings
        assert store.verify_chain().ok
    finally:
        store.close()


@pytest.mark.integration
async def test_p2_i_05_audit_mode_allows_and_marks_would_deny(tmp_path: Path) -> None:
    """P2-I-05: In audit mode, denied tool is allowed and recorded with would_deny=1."""
    policy_path = _write_policy(tmp_path)
    db_path = tmp_path / "evidence.db"
    cfg_path = _write_gateway_cfg(
        tmp_path,
        mode="audit",
        policy_path=policy_path,
        db_path=db_path,
        identities=[
            {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}},
        ],
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        listed = {t.name for t in await gw.list_tools()}
        assert "collide__search" in listed
        res = await gw.call_tool("collide__search", {"query": "q"})
        assert not res.is_error
        assert _first_text(res) == "collide:search"

    store = EvidenceStore(db_path)
    try:
        rows = [r for r in store.tail(50) if r.kind == "call"]
        assert len(rows) == 1
        assert rows[0].decision == "allow"
        assert rows[0].reason == "allow.audit"
        assert rows[0].would_deny == 1
        assert store.verify_chain().ok
    finally:
        store.close()


@pytest.mark.integration
async def test_p2_i_07_100_parallel_calls_produce_gapless_chain(tmp_path: Path) -> None:
    """P2-I-07: 100 parallel calls produce 100 verified sequential records with no gaps."""
    policy_path = _write_policy(tmp_path)
    db_path = tmp_path / "evidence.db"
    cfg_path = _write_gateway_cfg(
        tmp_path,
        mode="enforce",
        policy_path=policy_path,
        db_path=db_path,
        identities=[
            {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}},
        ],
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        results = await asyncio.gather(
            *(gw.call_tool("collide__read_file", {"path": f"p-{i}"}) for i in range(100))
        )
        assert all(not r.is_error for r in results)

    store = EvidenceStore(db_path)
    try:
        verification = store.verify_chain()
        assert verification.ok
        all_rows = store.tail(verification.checked_count)
        call_rows = [r for r in all_rows if r.kind == "call"]
        assert len(call_rows) == 100
        assert [r.seq for r in all_rows] == list(range(1, verification.checked_count + 1))
    finally:
        store.close()
