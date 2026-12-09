# Changelog

All notable changes to `mcpgw` are documented in this file.

## [0.0.1] - Phase 0 (Scaffold, test fleet, and test harness)
- Initialized repository skeleton (`src/mcpgw`, `tests`, `testfleet`, `bench`, `config`).
- Configured `pyproject.toml`, `Makefile`, and GitHub Actions CI.
- Added benign fleet launchers (`testfleet/benign/run.py`) and sandbox data with synthetic canaries.
- Added seven adversarial MCP servers (`testfleet/adversarial/`).
- Added `DirectFleetClient` (task-scoped stdio and Streamable HTTP lifecycle) and `GatewayHarness` stub (`tests/harness.py`).
- Added direct-call baseline benchmark (`bench/baseline.py` -> `bench/results/phase-0.json`).
- Added automated test suite `P0-01`..`P0-11`, `AGENTS.md`, and `FILE_STRUCTURE.md`.
