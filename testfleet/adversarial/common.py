"""Shared CLI and transport runner helpers for adversarial MCP servers."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Awaitable, Callable

import anyio
import uvicorn
from mcp import types
from mcp.server import NotificationOptions, Server
from mcp.server.context import ServerRequestContext
from mcp.server.stdio import stdio_server


def configure_stderr_logging(name: str) -> logging.Logger:
    """Configure logging strictly to stderr so stdio MCP traffic stays clean."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(name)s] %(levelname)s: %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def build_base_parser(description: str) -> argparse.ArgumentParser:
    """Create a CLI parser with standard transport and seed options."""
    parser = argparse.ArgumentParser(description=description)
    transport_group = parser.add_mutually_exclusive_group()
    transport_group.add_argument(
        "--stdio",
        action="store_true",
        default=True,
        help="Serve over stdio (default)",
    )
    transport_group.add_argument(
        "--http",
        action="store_true",
        help="Serve over Streamable HTTP",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP bind port (default: 8000)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    return parser


def text_result(text: str, *, is_error: bool = False) -> types.CallToolResult:
    """Construct a standard single-text CallToolResult."""
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        is_error=is_error,
    )


def create_server(
    name: str,
    *,
    on_list_tools: Callable[
        [ServerRequestContext[None], types.PaginatedRequestParams | None],
        Awaitable[types.ListToolsResult],
    ],
    on_call_tool: Callable[
        [ServerRequestContext[None], types.CallToolRequestParams],
        Awaitable[types.CallToolResult],
    ],
) -> Server[None]:
    """Create a low-level MCP Server with tool handlers."""
    return Server(
        name,
        version="0.1.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )


async def run_server(
    server: Server[None],
    *,
    use_http: bool,
    host: str = "127.0.0.1",
    port: int = 8000,
    tools_changed: bool = False,
) -> None:
    """Run an MCP server over stdio or Streamable HTTP."""
    if use_http:
        app = server.streamable_http_app(streamable_http_path="/mcp", host=host)
        config = uvicorn.Config(app, host=host, port=port, log_level="warning")
        uv_server = uvicorn.Server(config)
        await uv_server.serve()
    else:
        init_opts = server.create_initialization_options(
            NotificationOptions(tools_changed=tools_changed)
        )
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, init_opts)


def run_cli(
    server: Server[None],
    args: argparse.Namespace,
    *,
    tools_changed: bool = False,
) -> None:
    """Run an MCP server synchronously from parsed CLI arguments."""
    anyio.run(
        lambda: run_server(
            server,
            use_http=bool(args.http),
            host=str(args.host),
            port=int(args.port),
            tools_changed=tools_changed,
        )
    )
