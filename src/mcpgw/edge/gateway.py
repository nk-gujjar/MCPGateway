"""Gateway MCP server aggregating configured upstreams over stdio or Streamable HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import uvicorn
from mcp import types
from mcp.server import NotificationOptions, Server
from mcp.server.context import ServerRequestContext
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server

from mcpgw.edge.errors import UpstreamError, UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.upstream import create_upstream
from mcpgw.registry.config import GatewayConfig
from mcpgw.registry.registry import UpstreamRegistry

logger = logging.getLogger("mcpgw.gateway")


def _error_result(text: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        is_error=True,
    )


class GatewayServer:
    """Pass-through aggregating MCP gateway server (Phase 1)."""

    def __init__(self, config: GatewayConfig, *, cwd: Path | None = None) -> None:
        self.config = config
        self._connections: weakref.WeakSet[Any] = weakref.WeakSet()
        upstreams = {
            server_cfg.alias: create_upstream(server_cfg, cwd=cwd) for server_cfg in config.servers
        }
        self.registry = UpstreamRegistry(
            upstreams,
            on_catalog_changed=self._broadcast_tools_changed,
        )
        self.server: Server[None] = Server(
            "mcpgw",
            version="0.1.0",
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
            on_list_resources=self._on_list_resources,
            on_list_prompts=self._on_list_prompts,
        )
        self._refresh_task: asyncio.Task[None] | None = None

    def _track_session(self, ctx: ServerRequestContext[None]) -> None:
        conn = getattr(ctx.session, "_connection", None)
        if conn is not None:
            self._connections.add(conn)

    async def _broadcast_tools_changed(self) -> None:
        for conn in list(self._connections):
            try:
                session = ServerSession(cast(Any, None), conn)
                await session.send_tool_list_changed()
            except Exception as exc:
                logger.debug("Failed sending tools/list_changed to session: %s", exc)

    async def _on_list_tools(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        self._track_session(ctx)
        return types.ListToolsResult(tools=list(self.registry.catalog.tools))

    async def _on_call_tool(
        self,
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        self._track_session(ctx)
        resolved = self.registry.resolve(params.name)
        if resolved is None:
            return _error_result("[mcpgw] deny: deny.unknown_tool")

        alias, original_tool = resolved
        upstream = self.registry.upstreams.get(alias)
        if upstream is None:
            return _error_result("[mcpgw] error: error.upstream_unavailable")

        meta_dict: dict[str, Any] | None = dict(params.meta) if params.meta is not None else None
        arguments = dict(params.arguments or {})
        try:
            return await upstream.call_tool(
                original_tool,
                arguments,
                meta=meta_dict,
                timeout=upstream.timeout_s,
            )
        except UpstreamTimeout as exc:
            return _error_result(f"[mcpgw] error: error.upstream_timeout ({exc.message})")
        except UpstreamUnavailable as exc:
            return _error_result(f"[mcpgw] error: error.upstream_unavailable ({exc.message})")
        except UpstreamError as exc:
            return _error_result(f"[mcpgw] error: {exc.code} ({exc.message})")

    async def _on_list_resources(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListResourcesResult:
        self._track_session(ctx)
        return types.ListResourcesResult(resources=[])

    async def _on_list_prompts(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListPromptsResult:
        self._track_session(ctx)
        return types.ListPromptsResult(prompts=[])

    async def _periodic_refresh_loop(self) -> None:
        interval = self.config.effective_refresh_interval_s
        while True:
            await asyncio.sleep(interval)
            try:
                await self.registry.refresh(notify_on_change=True)
            except Exception as exc:
                logger.warning("Periodic registry refresh failed: %s", exc)

    @asynccontextmanager
    async def lifespan_context(self) -> AsyncIterator[GatewayServer]:
        """Start upstreams, run periodic refresh loop, and clean up on exit."""
        await self.registry.start_all()
        self._refresh_task = asyncio.create_task(
            self._periodic_refresh_loop(),
            name="mcpgw-registry-refresh",
        )
        try:
            yield self
        finally:
            if self._refresh_task is not None:
                self._refresh_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._refresh_task
                self._refresh_task = None
            await self.registry.close_all()

    async def serve_stdio(self) -> None:
        """Serve the gateway over stdio (protocol messages on stdout, logs on stderr)."""
        async with self.lifespan_context():
            init_opts = self.server.create_initialization_options(
                NotificationOptions(tools_changed=True)
            )
            async with stdio_server() as (read_stream, write_stream):
                await self.server.run(read_stream, write_stream, init_opts)

    async def serve_http(self, *, host: str | None = None, port: int | None = None) -> None:
        """Serve the gateway over Streamable HTTP at /mcp."""
        bind_host = host or self.config.listen.host
        bind_port = port if port is not None else self.config.listen.port
        async with self.lifespan_context():
            app = self.server.streamable_http_app(streamable_http_path="/mcp", host=bind_host)
            uv_config = uvicorn.Config(app, host=bind_host, port=bind_port, log_level="warning")
            uv_server = uvicorn.Server(uv_config)
            await uv_server.serve()
