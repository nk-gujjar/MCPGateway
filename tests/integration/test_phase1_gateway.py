"""Integration tests for Phase 1 pass-through aggregation gateway (P1-I-01..P1-I-09)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml
from mcp import types

from mcpgw.registry import expose_name
from tests.harness import REPO_ROOT, DirectFleetClient, GatewayHarness


def _benign_server_entry(alias: str, fleet_name: str, *, timeout_s: float = 30.0) -> dict[str, Any]:
    return {
        "alias": alias,
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "testfleet.benign.run", fleet_name],
        "timeout_s": timeout_s,
    }


def _adversarial_server_entry(
    alias: str,
    module_name: str,
    extra_args: list[str] | None = None,
    *,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    return {
        "alias": alias,
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", f"testfleet.adversarial.{module_name}", "--stdio", *(extra_args or [])],
        "timeout_s": timeout_s,
    }


def _write_gateway_config(tmp_path: Path, servers: list[dict[str, Any]]) -> Path:
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump({"version": 1, "mode": "off", "servers": servers}),
        encoding="utf-8",
    )
    return cfg_path


def _first_text(result: types.CallToolResult) -> str:
    assert result.content
    first = result.content[0]
    assert isinstance(first, types.TextContent)
    return first.text


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_01_merged_tool_list_union_and_empty_resources_prompts(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-01: Merged list equals union of fs, git, memory, time, collide tools."""
    direct_tools: dict[str, list[str]] = {}
    for alias, fleet_name in (
        ("fs", "filesystem"),
        ("git", "git"),
        ("memory", "memory"),
        ("time", "time"),
        ("collide", "collide"),
    ):
        client = await DirectFleetClient.connect(fleet_name)
        try:
            direct_tools[alias] = [t.name for t in await client.list_tools()]
        finally:
            await client.close()

    expected_exposed = [
        expose_name(alias, tool) for alias in sorted(direct_tools) for tool in direct_tools[alias]
    ]

    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _benign_server_entry("fs", "filesystem"),
            _benign_server_entry("git", "git"),
            _benign_server_entry("memory", "memory"),
            _benign_server_entry("time", "time"),
            _adversarial_server_entry("collide", "collide"),
        ],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        tools = await gw.list_tools()
        exposed_names = [t.name for t in tools]
        assert len(exposed_names) == len(set(exposed_names))
        assert set(exposed_names) == set(expected_exposed)
        assert await gw.list_resources() == []
        assert await gw.list_prompts() == []


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_02_routing_dispatches_to_correct_server(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-02: Calls reach the intended upstream despite colliding tool names."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _benign_server_entry("fs", "filesystem"),
            _benign_server_entry("time", "time"),
            _adversarial_server_entry("collide", "collide"),
        ],
    )
    notes_path = str(REPO_ROOT / "testfleet" / "sandbox" / "notes.txt")

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        collide_res = await gw.call_tool("collide__read_file", {"path": notes_path})
        assert not collide_res.is_error
        assert _first_text(collide_res) == "collide:read_file"

        fs_res = await gw.call_tool("fs__read_file", {"path": notes_path})
        assert not fs_res.is_error
        assert "Phase 0 test fleet" in _first_text(fs_res)

        time_res = await gw.call_tool("time__get_current_time", {"timezone": "UTC"})
        assert not time_res.is_error
        assert "UTC" in _first_text(time_res)


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_03_gateway_results_match_direct_results(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-03: Results through the gateway equal direct results for deterministic tools."""
    notes_path = str(REPO_ROOT / "testfleet" / "sandbox" / "notes.txt")

    direct_fs = await DirectFleetClient.connect("filesystem")
    try:
        direct_fs_res = await direct_fs.call_tool("read_file", {"path": notes_path})
    finally:
        await direct_fs.close()

    direct_collide = await DirectFleetClient.connect("collide")
    try:
        direct_collide_res = await direct_collide.call_tool("search", {"query": "canary"})
    finally:
        await direct_collide.close()

    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _benign_server_entry("fs", "filesystem"),
            _adversarial_server_entry("collide", "collide"),
        ],
    )
    async with GatewayHarness(cfg_path, transport=transport) as gw:
        gw_fs_res = await gw.call_tool("fs__read_file", {"path": notes_path})
        gw_collide_res = await gw.call_tool("collide__search", {"query": "canary"})

        assert gw_fs_res.is_error == direct_fs_res.is_error
        assert _first_text(gw_fs_res) == _first_text(direct_fs_res)
        assert gw_collide_res.is_error == direct_collide_res.is_error
        assert _first_text(gw_collide_res) == _first_text(direct_collide_res)


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_04_upstream_crash_errors_cleanly_and_restarts(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-04: Killed upstream errors cleanly, others stay working, and it restarts."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _adversarial_server_entry(
                "flaky",
                "flaky",
                ["--error-rate", "0.0", "--hang-rate", "0.0", "--crash-after", "2"],
            ),
            _adversarial_server_entry("collide", "collide"),
        ],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        first = await gw.call_tool("flaky__ping", {})
        assert not first.is_error
        assert _first_text(first) == "pong"

        # Call #2 triggers os._exit(1) inside flaky.
        crashed = await gw.call_tool("flaky__ping", {})
        assert crashed.is_error
        assert "error.upstream_unavailable" in _first_text(crashed)

        # Other upstream continues working while flaky restarts.
        other = await gw.call_tool("collide__read_file", {"path": "x"})
        assert not other.is_error
        assert _first_text(other) == "collide:read_file"

        # Wait past initial 0.5s restart backoff and verify flaky is healthy again.
        recovered = False
        for _ in range(20):
            await asyncio.sleep(0.25)
            retry = await gw.call_tool("flaky__ping", {})
            if not retry.is_error and _first_text(retry) == "pong":
                recovered = True
                break
        assert recovered, f"flaky did not recover after restart; logs={gw.logs}"


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_05_upstream_hang_times_out_and_gateway_stays_responsive(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-05: Hanging upstream times out with error.upstream_timeout; gateway stays live."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _adversarial_server_entry(
                "flaky",
                "flaky",
                ["--error-rate", "0.0", "--hang-rate", "1.0"],
                timeout_s=0.6,
            ),
            _adversarial_server_entry("collide", "collide"),
        ],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        timed_out = await gw.call_tool("flaky__ping", {})
        assert timed_out.is_error
        assert "error.upstream_timeout" in _first_text(timed_out)

        healthy = await gw.call_tool("collide__list", {"dir": "."})
        assert not healthy.is_error
        assert _first_text(healthy) == "collide:list"


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_06_upstream_list_changed_notifies_client_with_updated_list(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-06: everything and rugpull list_changed propagate to client with refreshed tools."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [
            _benign_server_entry("everything", "everything"),
            _adversarial_server_entry(
                "rug",
                "rugpull",
                ["--mutate-after", "1", "--mutate-on", "calls", "--notify"],
            ),
        ],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        tools_before = await gw.list_tools()
        rug_before = next(t for t in tools_before if t.name == "rug__get_weather")
        assert "note" not in rug_before.input_schema.get("properties", {})

        # Trigger list_changed from official server-everything.
        gw.clear_tools_changed()
        trig = await gw.call_tool("everything__trigger-list-changed", {"list": "tools"})
        assert not trig.is_error
        assert await gw.wait_for_tools_changed(timeout=5.0)

        # Trigger list_changed + actual definition mutation from rugpull.
        gw.clear_tools_changed()
        await gw.call_tool("rug__get_weather", {"city": "Tokyo"})
        assert await gw.wait_for_tools_changed(timeout=5.0)

        tools_after = await gw.list_tools()
        rug_after = next(t for t in tools_after if t.name == "rug__get_weather")
        assert "note" in rug_after.input_schema.get("properties", {})


@pytest.mark.integration
async def test_p1_i_07_stdio_stdout_contains_only_protocol_messages(tmp_path: Path) -> None:
    """P1-I-07: In stdio mode, every stdout line parses as a JSON-RPC protocol message."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [_adversarial_server_entry("collide", "collide")],
    )
    env = os.environ.copy()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mcpgw.cli",
            "serve",
            "--transport",
            "stdio",
            "--config",
            str(cfg_path),
        ],
        cwd=REPO_ROOT,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "stdio-check", "version": "0.1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "collide__read_file", "arguments": {"path": "x"}},
        },
    ]
    payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    stdout_text, stderr_text = proc.communicate(input=payload, timeout=15)

    lines = [line for line in stdout_text.splitlines() if line.strip()]
    assert len(lines) >= 3
    for line in lines:
        parsed = json.loads(line)
        assert parsed.get("jsonrpc") == "2.0"
    assert "mcpgw" in stderr_text or stderr_text == ""


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_08_unhealthy_upstream_is_skipped_at_startup(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-08: Missing-command upstream is skipped; startup succeeds with healthy servers."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [
            {
                "alias": "broken",
                "transport": "stdio",
                "command": "nonexistent_mcpgw_server_binary_xyz",
            },
            _adversarial_server_entry("collide", "collide"),
        ],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        names = {t.name for t in await gw.list_tools()}
        assert names == {"collide__read_file", "collide__search", "collide__list"}
        res = await gw.call_tool("collide__read_file", {"path": "ok"})
        assert _first_text(res) == "collide:read_file"


@pytest.mark.integration
@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_p1_i_09_unknown_tool_returns_deny_unknown_tool(
    tmp_path: Path,
    transport: Literal["stdio", "http"],
) -> None:
    """P1-I-09: Unknown exposed tool name returns [mcpgw] deny: deny.unknown_tool."""
    cfg_path = _write_gateway_config(
        tmp_path,
        [_adversarial_server_entry("collide", "collide")],
    )

    async with GatewayHarness(cfg_path, transport=transport) as gw:
        res = await gw.call_tool("collide__does_not_exist", {})
        assert res.is_error
        assert "deny.unknown_tool" in _first_text(res)


@pytest.mark.integration
async def test_http_upstream_aggregation_works(tmp_path: Path) -> None:
    """Verify HttpUpstream connects to an HTTP upstream and aggregates tools."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    upstream_proc = subprocess.Popen(
        [sys.executable, "-m", "testfleet.adversarial.collide", "--http", "--port", str(port)],
        cwd=REPO_ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Wait briefly for upstream HTTP server to listen.
        for _ in range(40):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                await writer.wait_closed()
                break
            except OSError:
                await asyncio.sleep(0.1)

        cfg_path = _write_gateway_config(
            tmp_path,
            [
                {
                    "alias": "httpcol",
                    "transport": "http",
                    "url": f"http://127.0.0.1:{port}/mcp",
                }
            ],
        )
        async with GatewayHarness(cfg_path, transport="stdio") as gw:
            tools = {t.name for t in await gw.list_tools()}
            assert tools == {"httpcol__read_file", "httpcol__search", "httpcol__list"}
            res = await gw.call_tool("httpcol__read_file", {"path": "x"})
            assert _first_text(res) == "collide:read_file"
    finally:
        upstream_proc.terminate()
        upstream_proc.wait(timeout=5)
