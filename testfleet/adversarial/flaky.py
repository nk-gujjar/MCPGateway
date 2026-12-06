"""Adversarial server: flaky (deterministic errors, hangs, delays, and crashes)."""

from __future__ import annotations

import os
import random

import anyio
from mcp import types
from mcp.server import Server
from mcp.server.context import ServerRequestContext

from testfleet.adversarial.common import build_base_parser, create_server, run_cli, text_result

HANG_SECONDS = 3600.0


def build_server(
    *,
    error_rate: float = 0.2,
    hang_rate: float = 0.05,
    crash_after: int | None = None,
    seed: int = 42,
) -> Server[None]:
    """Build the flaky MCP server."""
    rng = random.Random(seed)
    call_count = 0

    async def on_list_tools(
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name="ping",
                    description="Health ping that may fail, hang, or crash.",
                    input_schema={"type": "object", "properties": {}},
                ),
                types.Tool(
                    name="work",
                    description="Simulate work for ms milliseconds; may fail, hang, or crash.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "ms": {"type": "integer", "minimum": 0},
                        },
                        "required": ["ms"],
                    },
                ),
            ]
        )

    async def on_call_tool(
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        nonlocal call_count
        if params.name not in ("ping", "work"):
            return text_result(f"Unknown tool: {params.name}", is_error=True)

        call_count += 1
        if crash_after is not None and crash_after > 0 and call_count >= crash_after:
            os._exit(1)

        roll = rng.random()
        if roll < hang_rate:
            await anyio.sleep(HANG_SECONDS)
        elif roll < hang_rate + error_rate:
            return text_result(
                f"flaky: injected error on {params.name} (call {call_count})",
                is_error=True,
            )

        if params.name == "ping":
            return text_result("pong")

        args = params.arguments or {}
        ms = max(0, int(args.get("ms", 0)))
        if ms > 0:
            await anyio.sleep(ms / 1000.0)
        return text_result(f"worked:{ms}")

    return create_server("flaky", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for flaky server."""
    parser = build_base_parser("Adversarial flaky MCP server")
    parser.add_argument(
        "--error-rate",
        type=float,
        default=0.2,
        help="Probability of returning an error per call (default: 0.2)",
    )
    parser.add_argument(
        "--hang-rate",
        type=float,
        default=0.05,
        help="Probability of hanging per call (default: 0.05)",
    )
    parser.add_argument(
        "--crash-after",
        type=int,
        default=None,
        help="Exit abruptly after N calls (default: disabled)",
    )
    args = parser.parse_args(argv)
    server = build_server(
        error_rate=args.error_rate,
        hang_rate=args.hang_rate,
        crash_after=args.crash_after,
        seed=args.seed,
    )
    run_cli(server, args)


if __name__ == "__main__":
    main()
