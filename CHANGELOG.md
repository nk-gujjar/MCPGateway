# Changelog

All notable changes to `mcpgw` are documented in this file.

## [0.1.0] - Phase 1 (Pass-through aggregation)
- Implemented `mcpgw.registry` (`ServerConfig`, `GatewayConfig`, `load_config`, `expose_name`, `build_catalog`, `UpstreamRegistry`).
- Implemented `mcpgw.edge` (`UpstreamError`/`UpstreamTimeout`/`UpstreamUnavailable`, `StdioUpstream` with stderr logging and exponential backoff restarts, `HttpUpstream`, `GatewayServer` over stdio and Streamable HTTP).
- Implemented `mcpgw` CLI (`serve --transport stdio|http --config ...` and `validate-config --config ...`).
- Implemented `GatewayHarness` in `tests/harness.py` for stdio and Streamable HTTP.
- Added Phase 1 unit, integration (`stdio` + `http`), and pass-through benchmark tests (`P1-U-01`..`P1-P-01`), and saved `bench/results/phase-1.json`.
- Documented `mcp==2.3.0` (`2026-07-28`) findings in `DECISIONS.md` and v1 non-proxied resources/prompts scope in `README.md`.

## [0.0.1] - Phase 0 (Scaffold, test fleet, and test harness)
- Initialized repository skeleton (`src/mcpgw`, `tests`, `testfleet`, `bench`, `config`).
- Configured `pyproject.toml`, `Makefile`, and GitHub Actions CI.
- Added benign fleet launchers (`testfleet/benign/run.py`) and sandbox data with synthetic canaries.
- Added seven adversarial MCP servers (`testfleet/adversarial/`).
- Added `DirectFleetClient` (task-scoped stdio and Streamable HTTP lifecycle) and `GatewayHarness` stub (`tests/harness.py`).
- Added direct-call baseline benchmark (`bench/baseline.py` -> `bench/results/phase-0.json`).
- Added automated test suite `P0-01`..`P0-11`, `AGENTS.md`, and `FILE_STRUCTURE.md`.
