"""In-process unit tests for Phase 1 registry, edge upstreams, gateway server, and CLI."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, patch

import anyio
import pytest
import uvicorn
import yaml
from mcp import ClientSession, types
from mcp.server import NotificationOptions
from mcp.shared.exceptions import MCPError

from mcpgw.cli import app as cli_app
from mcpgw.edge.errors import UpstreamError, UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.gateway import GatewayServer
from mcpgw.edge.upstream import Health, HttpUpstream, StdioUpstream, _map_mcp_error, create_upstream
from mcpgw.registry import (
    DuplicateExposedNameError,
    GatewayConfig,
    ServerConfig,
    UpstreamRegistry,
)


class _FakeUpstream:
    def __init__(
        self,
        alias: str,
        tools: list[types.Tool] | None = None,
        *,
        timeout_s: float = 5.0,
        start_exc: Exception | None = None,
        list_exc: Exception | None = None,
        call_exc: Exception | None = None,
        close_exc: Exception | None = None,
    ) -> None:
        self.alias = alias
        self.timeout_s = timeout_s
        self.on_tools_changed: Callable[[], Awaitable[None] | None] | None = None
        self._tools = tools or []
        self._start_exc = start_exc
        self._list_exc = list_exc
        self._call_exc = call_exc
        self._close_exc = close_exc
        self.last_call: tuple[str, dict[str, Any], dict[str, Any] | None] | None = None

    async def start(self) -> None:
        if self._start_exc is not None:
            raise self._start_exc

    async def list_tools(self) -> list[types.Tool]:
        if self._list_exc is not None:
            raise self._list_exc
        return list(self._tools)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult:
        self.last_call = (name, arguments, meta)
        if self._call_exc is not None:
            raise self._call_exc
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"{self.alias}:{name}")],
            is_error=False,
        )

    async def close(self) -> None:
        if self._close_exc is not None:
            raise self._close_exc


def _tool(name: str) -> types.Tool:
    return types.Tool(
        name=name,
        description=f"Tool {name}",
        input_schema={"type": "object", "properties": {}},
    )


def test_upstream_errors_and_mapping() -> None:
    err = UpstreamError("code.x", "boom")
    assert err.code == "code.x"
    assert err.message == "boom"
    assert isinstance(UpstreamTimeout("t"), UpstreamError)
    assert isinstance(UpstreamUnavailable("u"), UpstreamError)

    closed = _map_mcp_error("s", MCPError(-32000, "Connection closed"))
    assert isinstance(closed, UpstreamUnavailable)
    proto = _map_mcp_error("s", MCPError(-32602, "Invalid params"))
    assert not isinstance(proto, UpstreamUnavailable)
    assert proto.code == "upstream.-32602"


def test_upstream_constructors_validate_transport() -> None:
    with pytest.raises(ValueError, match="transport='stdio'"):
        StdioUpstream(ServerConfig(alias="a", transport="http", url="http://127.0.0.1:8000/mcp"))
    with pytest.raises(ValueError, match="transport='http'"):
        HttpUpstream(ServerConfig(alias="a", transport="stdio", command="echo"))

    s = create_upstream(ServerConfig(alias="s", transport="stdio", command="echo"))
    h = create_upstream(ServerConfig(alias="h", transport="http", url="http://127.0.0.1:8000/mcp"))
    assert isinstance(s, StdioUpstream)
    assert isinstance(h, HttpUpstream)


async def test_registry_start_refresh_collision_and_close() -> None:
    notifications = 0

    async def on_changed() -> None:
        nonlocal notifications
        notifications += 1

    good = _FakeUpstream("good", [_tool("ping")])
    bad_start = _FakeUpstream(
        "bad",
        start_exc=RuntimeError("boom"),
        list_exc=RuntimeError("unhealthy"),
        close_exc=RuntimeError("close boom"),
    )
    reg = UpstreamRegistry({"good": good, "bad": bad_start}, on_catalog_changed=on_changed)

    await reg.start_all()
    assert reg.resolve("good__ping") == ("good", "ping")
    assert notifications == 0

    # No-op refresh does not notify.
    assert await reg.refresh(notify_on_change=True) is False
    assert notifications == 0

    # Changing tools triggers notification.
    good._tools = [_tool("ping"), _tool("pong")]
    assert await reg.refresh(notify_on_change=True) is True
    assert notifications == 1

    # Upstream list_changed forces refresh + notification even if tools match.
    assert good.on_tools_changed is not None
    maybe_coro = good.on_tools_changed()
    assert maybe_coro is not None
    await maybe_coro
    assert notifications == 2

    # Collision during refresh propagates DuplicateExposedNameError.
    good._tools = [_tool("a.b"), _tool("a:b")]
    with pytest.raises(DuplicateExposedNameError):
        await reg.refresh()

    await reg.close_all()


async def test_gateway_server_in_process_routing_meta_and_errors() -> None:
    cfg = GatewayConfig(
        version=1,
        mode="off",
        refresh_interval_s=0.05,
        servers=[],
    )
    gw = GatewayServer(cfg)

    ok_up = _FakeUpstream("ok", [_tool("echo")])
    timeout_up = _FakeUpstream("slow", [_tool("hang")], call_exc=UpstreamTimeout("too slow"))
    down_up = _FakeUpstream("down", [_tool("gone")], call_exc=UpstreamUnavailable("dead"))
    err_up = _FakeUpstream("err", [_tool("bad")], call_exc=UpstreamError("upstream.-32602", "bad"))
    gw.registry = UpstreamRegistry(
        {"ok": ok_up, "slow": timeout_up, "down": down_up, "err": err_up},
        on_catalog_changed=gw._broadcast_tools_changed,
    )

    c2s_w, c2s_r = anyio.create_memory_object_stream[Any](16)
    s2c_w, s2c_r = anyio.create_memory_object_stream[Any](16)
    notifs: list[Any] = []

    async def msg_handler(msg: Any) -> None:
        if isinstance(msg, types.ToolListChangedNotification):
            notifs.append(msg)

    async with gw.lifespan_context():
        init_opts = gw.server.create_initialization_options(NotificationOptions(tools_changed=True))
        async with anyio.create_task_group() as tg:
            tg.start_soon(gw.server.run, c2s_r, s2c_w, init_opts)
            async with ClientSession(
                s2c_r, c2s_w, message_handler=cast(Any, msg_handler)
            ) as client:
                await client.initialize()
                tools_res = await client.list_tools()
                assert {t.name for t in tools_res.tools} == {
                    "ok__echo",
                    "slow__hang",
                    "down__gone",
                    "err__bad",
                }
                assert (await client.list_resources()).resources == []
                assert (await client.list_prompts()).prompts == []

                # Forward _meta unchanged
                res_ok = await client.call_tool(
                    "ok__echo",
                    {"x": 1},
                    meta=cast(types.RequestParamsMeta, {"mcpgw/run_id": "run-123"}),
                )
                assert not res_ok.is_error
                assert ok_up.last_call is not None
                assert ok_up.last_call[2] is not None
                assert ok_up.last_call[2].get("mcpgw/run_id") == "run-123"

                # Unknown tool
                res_unknown = await client.call_tool("missing__tool", {})
                assert res_unknown.is_error
                assert isinstance(res_unknown.content[0], types.TextContent)
                assert "deny.unknown_tool" in res_unknown.content[0].text

                # Error mappings
                res_to = await client.call_tool("slow__hang", {})
                assert res_to.is_error
                assert isinstance(res_to.content[0], types.TextContent)
                assert "error.upstream_timeout" in res_to.content[0].text

                res_unavail = await client.call_tool("down__gone", {})
                assert res_unavail.is_error
                assert isinstance(res_unavail.content[0], types.TextContent)
                assert "error.upstream_unavailable" in res_unavail.content[0].text

                res_err = await client.call_tool("err__bad", {})
                assert res_err.is_error
                assert isinstance(res_err.content[0], types.TextContent)
                assert "upstream.-32602" in res_err.content[0].text

                # Periodic refresh detects new tool and broadcasts notification.
                ok_up._tools = [_tool("echo"), _tool("added")]
                await asyncio.sleep(0.15)
                assert len(notifs) >= 1

                tg.cancel_scope.cancel()


async def test_stdio_upstream_in_process_lifecycle_and_errors() -> None:
    # Missing command fails fast with UpstreamUnavailable.
    missing = StdioUpstream(
        ServerConfig(alias="missing", transport="stdio", command="nonexistent_cmd_xyz")
    )
    with pytest.raises(UpstreamUnavailable):
        await missing.start()
    h = await missing.health()
    assert h == Health(healthy=False, detail=h.detail, restarts=0)
    with pytest.raises(UpstreamUnavailable):
        await missing.list_tools()
    with pytest.raises(UpstreamUnavailable):
        await missing.call_tool("x", {})
    await missing.close()

    # Real adversarial server over StdioUpstream in-process.
    collide = StdioUpstream(
        ServerConfig(
            alias="collide",
            transport="stdio",
            command=sys.executable,
            args=["-m", "testfleet.adversarial.collide", "--stdio"],
            timeout_s=5.0,
        )
    )
    await collide.start()
    try:
        assert (await collide.health()).healthy is True
        tools = await collide.list_tools()
        assert {t.name for t in tools} == {"read_file", "search", "list"}
        res = await collide.call_tool("read_file", {"path": "x"}, meta={"mcpgw/run_id": "r1"})
        assert isinstance(res.content[0], types.TextContent)
        assert res.content[0].text == "collide:read_file"
    finally:
        await collide.close()

    # Hanging upstream triggers UpstreamTimeout.
    flaky = StdioUpstream(
        ServerConfig(
            alias="flaky",
            transport="stdio",
            command=sys.executable,
            args=[
                "-m",
                "testfleet.adversarial.flaky",
                "--stdio",
                "--error-rate",
                "0.0",
                "--hang-rate",
                "1.0",
            ],
            timeout_s=5.0,
        )
    )
    await flaky.start()
    try:
        with pytest.raises(UpstreamTimeout):
            await flaky.call_tool("ping", {}, timeout=0.4)
    finally:
        await flaky.close()


def test_cli_serve_and_validate_dispatch(tmp_path: Path) -> None:
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump({"version": 1, "mode": "off", "servers": []}),
        encoding="utf-8",
    )
    assert cli_app.main(["validate-config", "--config", str(cfg_path)]) == 0
    assert (
        cli_app.main(["serve", "--transport", "stdio", "--config", str(tmp_path / "bad.yaml")]) == 1
    )

    with patch.object(GatewayServer, "serve_stdio", new_callable=AsyncMock) as mock_stdio:
        rc = cli_app.main(["serve", "--transport", "stdio", "--config", str(cfg_path)])
        assert rc == 0
        mock_stdio.assert_awaited_once()

    with patch.object(GatewayServer, "serve_http", new_callable=AsyncMock) as mock_http:
        rc = cli_app.main(
            [
                "serve",
                "--transport",
                "http",
                "--config",
                str(cfg_path),
                "--host",
                "127.0.0.1",
                "--port",
                "9999",
            ]
        )
        assert rc == 0
        mock_http.assert_awaited_once_with(host="127.0.0.1", port=9999)


async def test_supervisor_restart_cap_and_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    up = StdioUpstream(ServerConfig(alias="sup", transport="stdio", command="echo"))
    attempts = 0

    async def fake_run(on_connected: Callable[[], None]) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            on_connected()
            return
        raise RuntimeError("reconnect failed")

    monkeypatch.setattr(up, "_run_session_once", fake_run)
    await up.start()
    assert up._supervisor_task is not None
    await asyncio.wait_for(up._supervisor_task, timeout=2.0)

    health = await up.health()
    assert not health.healthy
    assert "5 restarts in 10 minutes" in health.detail
    assert health.restarts == 5
    assert sleep_calls == [0.5, 1.0, 2.0, 4.0, 8.0]
    await up.close()


async def test_base_upstream_list_and_call_error_paths() -> None:
    up = StdioUpstream(ServerConfig(alias="err", transport="stdio", command="echo", timeout_s=0.1))

    class _FakeSession:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        async def list_tools(self) -> types.ListToolsResult:
            if self.mode == "timeout":
                await asyncio.sleep(1.0)
            if self.mode == "closed":
                raise MCPError(-32000, "Connection closed")
            if self.mode == "broken":
                raise anyio.BrokenResourceError()
            return types.ListToolsResult(tools=[])

        async def call_tool(self, *args: Any, **kwargs: Any) -> Any:
            if self.mode == "proto":
                raise MCPError(-32602, "Invalid params")
            if self.mode == "closed":
                raise MCPError(-32000, "Connection closed")
            if self.mode == "broken":
                raise anyio.ClosedResourceError()
            return types.EmptyResult()

    up._healthy = True
    up._session = _FakeSession("timeout")  # type: ignore[assignment]
    with pytest.raises(UpstreamTimeout):
        await up.list_tools()

    up._session = _FakeSession("closed")  # type: ignore[assignment]
    with pytest.raises(UpstreamUnavailable):
        await up.list_tools()

    up._healthy = True
    up._session = _FakeSession("broken")  # type: ignore[assignment]
    with pytest.raises(UpstreamUnavailable):
        await up.list_tools()

    up._healthy = True
    up._session = _FakeSession("proto")  # type: ignore[assignment]
    with pytest.raises(UpstreamError) as exc_info:
        await up.call_tool("x", {})
    assert exc_info.value.code == "upstream.-32602"

    up._healthy = True
    up._session = _FakeSession("closed")  # type: ignore[assignment]
    with pytest.raises(UpstreamUnavailable):
        await up.call_tool("x", {})

    up._healthy = True
    up._session = _FakeSession("broken")  # type: ignore[assignment]
    with pytest.raises(UpstreamUnavailable):
        await up.call_tool("x", {})

    up._healthy = True
    up._session = _FakeSession("unexpected")  # type: ignore[assignment]
    with pytest.raises(UpstreamError, match="Unexpected result type"):
        await up.call_tool("x", {})


async def test_gateway_serve_stdio_and_http_wiring(monkeypatch: pytest.MonkeyPatch) -> None:
    import contextlib

    from mcpgw.edge import gateway as gw_mod

    gw = GatewayServer(GatewayConfig(version=1, servers=[]))

    @contextlib.asynccontextmanager
    async def fake_stdio() -> Any:
        yield ("r", "w")

    monkeypatch.setattr(gw_mod, "stdio_server", fake_stdio)
    monkeypatch.setattr(gw.server, "run", AsyncMock())
    await gw.serve_stdio()
    gw.server.run.assert_awaited_once()  # type: ignore[attr-defined]

    class _FakeUVServer:
        def __init__(self, cfg: Any) -> None:
            self.cfg = cfg

        async def serve(self) -> None:
            return None

    monkeypatch.setattr(uvicorn, "Server", _FakeUVServer)
    await gw.serve_http(host="127.0.0.1", port=8799)
