# Changelog

All notable changes to `mcpgw` are documented in this file.

## [0.0.1] - Phase 0 (Scaffold, test fleet, and test harness)
- Initialized repository skeleton (`src/mcpgw`, `tests`, `testfleet`, `bench`, `config`).
- Configured `pyproject.toml`, `Makefile`, and GitHub Actions CI.
- Added benign fleet launchers (`testfleet/benign/run.py`) and sandbox data with synthetic canaries.
- Added seven adversarial MCP servers (`testfleet/adversarial/`).
- Added `DirectFleetClient` and `GatewayHarness` stub (`tests/harness.py`).
- Added direct-call baseline benchmark (`bench/baseline.py`).
