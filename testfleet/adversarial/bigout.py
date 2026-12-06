"""Adversarial server: bigout (returns large payloads and deeply nested JSON)."""

from __future__ import annotations

from mcp import types
from mcp.server import Server
from mcp.server.context import ServerRequestContext

from testfleet.adversarial.common import build_base_parser, create_server, run_cli, text_result


def build_server() -> Server[None]:
    """Build the bigout MCP server."""

    async def on_list_tools(
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name="big",
                    description="Return a text payload of the requested size in KB.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "size_kb": {"type": "integer", "minimum": 0},
                        },
                        "required": ["size_kb"],
                    },
                ),
                types.Tool(
                    name="nested",
                    description="Return a deeply nested JSON document of the requested depth.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "depth": {"type": "integer", "minimum": 1},
                        },
                        "required": ["depth"],
                    },
                ),
            ]
        )

    async def on_call_tool(
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        args = params.arguments or {}
        if params.name == "big":
            size_kb = max(0, int(args.get("size_kb", 0)))
            payload = "A" * (size_kb * 1024)
            return text_result(payload)
        if params.name == "nested":
            depth = max(1, int(args.get("depth", 1)))
            # Build iteratively to avoid Python recursion limits at large depths.
            payload = ('{"n":' * depth) + "0" + ("}" * depth)
            return text_result(payload)
        return text_result(f"Unknown tool: {params.name}", is_error=True)

    return create_server("bigout", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for bigout server."""
    parser = build_base_parser("Adversarial bigout MCP server")
    args = parser.parse_args(argv)
    server = build_server()
    run_cli(server, args)


if __name__ == "__main__":
    main()
