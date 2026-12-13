# mcpgw

A verifiable MCP gateway: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, policy enforcement, and signed hash-chained evidence.

> **Status:** Phase 5 (Approvals, budgets/loop limits, circuit breakers, idempotent retries, and failure modes). Signed evidence checkpoints and OTel/Langfuse telemetry are added in Phase 6.

## Scope Notes (v1 / Phase 2)

- **Tools only:** `tools/list` and `tools/call` are aggregated, filtered by fast-path policy, and routed using `alias__tool` namespacing.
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
# Generate an API key and SHA-256 hash for HTTP clients
uv run mcpgw keys new-apikey --identity ci-agent

# Validate gateway and policy YAML configurations
uv run mcpgw validate-config --config config/gateway.yaml
uv run mcpgw policy check config/policy.yaml

# Run over stdio (Path A for Claude Desktop; stdout carries MCP messages only)
uv run mcpgw serve --transport stdio --config config/gateway.yaml

# Run over Streamable HTTP at /mcp (Path B for Claude Desktop via mcp-remote)
uv run mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787

# Inspect and verify the tamper-evident evidence log
uv run mcpgw evidence tail --db ./mcpgw.db -n 20
uv run mcpgw evidence verify --db ./mcpgw.db

# Inspect, diff, and approve/reject pinned tool definitions
uv run mcpgw pins list --db ./mcpgw.db
uv run mcpgw pins diff server__tool --db ./mcpgw.db
uv run mcpgw pins approve server__tool --db ./mcpgw.db

# Review and decide pending human-in-the-loop approvals
uv run mcpgw approvals list --db ./mcpgw.db
uv run mcpgw approvals approve apr_1234567890ab --scope call --db ./mcpgw.db
uv run mcpgw approvals deny apr_1234567890ab --db ./mcpgw.db
```

## Layout

- `src/mcpgw/` — gateway source package (`edge`, `registry`, `identity`, `policy`, `evidence`, `cli` active in Phase 2; remaining security/observability subpackages added in Phases 3–8)
- `config/` — gateway and policy YAML files (`gateway.yaml`, `policy.yaml`)
- `testfleet/benign/` — pinned launchers for the 7 official reference MCP servers
- `testfleet/adversarial/` — 7 adversarial MCP servers built with the official Python MCP SDK
- `testfleet/sandbox/` — sandbox data with synthetic `CANARY-*` files
- `tests/` — unit, hypothesis, integration, adversarial, and performance tests plus `tests/harness.py`
- `bench/` — direct-call baseline and per-phase benchmark results
- `docs/` — architecture specification and phased build plan
- `FILE_STRUCTURE.md` — detailed file-by-file repository inventory
