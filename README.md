# mcpgw

A verifiable MCP gateway: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, policy enforcement, and signed hash-chained evidence.

> **Status:** Phase 0 (Scaffold, test fleet, and test harness). No gateway logic is implemented yet.

## Development

Prerequisites: Python 3.12, [`uv`](https://docs.astral.sh/uv/), and Node.js (`npx`).

```bash
uv sync
./testfleet/make_repo.sh
make lint typecheck test
```

## Layout

- `src/mcpgw/` — gateway source packages (placeholders in Phase 0)
- `testfleet/benign/` — pinned launchers for the 7 official reference MCP servers
- `testfleet/adversarial/` — 7 adversarial MCP servers built with the official Python MCP SDK
- `testfleet/sandbox/` — sandbox data with synthetic `CANARY-*` files
- `tests/` — unit, integration, adversarial, and performance tests plus `tests/harness.py`
- `bench/` — direct-call baseline and per-phase benchmark results
- `Docs/` — architecture specification and phased build plan
