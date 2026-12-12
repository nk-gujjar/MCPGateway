# mcpgw

A verifiable MCP gateway: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, policy enforcement, and signed hash-chained evidence.

> **Status:** Phase 1 (Pass-through aggregation over stdio and Streamable HTTP). Auth, policy enforcement, tool pinning, provenance, and signed evidence are not enabled yet.

## Scope Notes (v1 / Phase 1)

- **Tools only:** `tools/list` and `tools/call` are aggregated and routed across all configured upstreams using `alias__tool` namespacing.
- **Resources and prompts are not proxied:** `resources/list` and `prompts/list` intentionally return empty lists in v1.

## Development

Prerequisites: Python 3.12, [`uv`](https://docs.astral.sh/uv/), and Node.js (`>=24` for `@modelcontextprotocol/server-*` 2.x).

```bash
uv sync
./testfleet/make_repo.sh
make lint typecheck test
```

## Usage

```bash
# Validate a gateway YAML config
uv run mcpgw validate-config --config config/gateway.yaml

# Run over stdio (Path A for Claude Desktop; stdout carries MCP messages only)
uv run mcpgw serve --transport stdio --config config/gateway.yaml

# Run over Streamable HTTP at /mcp (Path B for Claude Desktop via mcp-remote)
uv run mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787
```

## Layout

- `src/mcpgw/` — gateway source package (`edge`, `registry`, `cli` active in Phase 1; security/observability subpackages added in Phases 2–8)
- `testfleet/benign/` — pinned launchers for the 7 official reference MCP servers
- `testfleet/adversarial/` — 7 adversarial MCP servers built with the official Python MCP SDK
- `testfleet/sandbox/` — sandbox data with synthetic `CANARY-*` files
- `tests/` — unit, integration, adversarial, and performance tests plus `tests/harness.py`
- `bench/` — direct-call baseline and per-phase benchmark results
- `docs/` — architecture specification and phased build plan
- `FILE_STRUCTURE.md` — detailed file-by-file repository inventory
