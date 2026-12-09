# Architectural Decisions and Deviations

This file records design choices not covered by the specification, pinned dependency versions, and any deviations from `docs/ARCHITECTURE.md` or phase plans.

## Phase 0

### Pinned Versions
- **Python:** `3.12` (`.python-version`, `requires-python = ">=3.12"` in `pyproject.toml`)
- **`mcp` SDK:** `2.3.0` (exact pin in `pyproject.toml`; advertises `LATEST_PROTOCOL_VERSION = "2026-07-28"`)
- **Benign fleet servers** (`testfleet/versions.lock`):
  - `filesystem`: `@modelcontextprotocol/server-filesystem@2.4.2` (`npx`)
  - `fetch`: `mcp-server-fetch==2026.12.5` (`uvx`)
  - `git`: `mcp-server-git==2026.12.5` (`uvx`)
  - `memory`: `@modelcontextprotocol/server-memory@2.2.3` (`npx`)
  - `time`: `mcp-server-time==2026.12.5` (`uvx`)
  - `everything`: `@modelcontextprotocol/server-everything@2.4.1` (`npx`)
  - `sequentialthinking`: `@modelcontextprotocol/server-sequential-thinking@2.2.1` (`npx`)

### Technical Findings & Decisions
1. **Node.js `>=24` required for benign npm servers:** All four `@modelcontextprotocol/server-*` `2.x` packages declare `"engines": {"node": ">=24"}` (for example, `server-filesystem@2.4.2` imports `util.getSystemErrorMessage`, which fails on Node 20). `testfleet/benign/run.py` automatically checks `node -v` and prepends Homebrew's Node 24+ bin directory when available; `.github/workflows/ci.yml` sets `node-version: "24"`.
2. **`mcp==2.3.0` low-level server & model API differences vs. v1 snippets:**
   - `mcp.server.Server` accepts `on_list_tools` and `on_call_tool` callbacks directly in `__init__` (rather than decorator methods on `Server`).
   - Pydantic model attributes use snake_case (`Tool.input_schema`, `CallToolResult.is_error`), while wire JSON aliases remain camelCase (`inputSchema`, `isError`).
   - `types.ServerNotification` is a Python union type rather than a `RootModel` with `.root`, so handlers check `isinstance(message, types.ToolListChangedNotification)` directly.
3. **`DirectFleetClient` task-scoped lifecycle (`tests/harness.py`):** Because `mcp.client.stdio.stdio_client` and `streamable_http_client` manage `anyio` task groups/cancel scopes that must be entered and exited in the same asyncio task, `DirectFleetClient.connect()` owns an `AsyncExitStack` inside a dedicated background `asyncio.Task` so `pytest-asyncio` fixture teardowns can close clients cleanly from any task. Loopback HTTP tests pass `trust_env=False` to `httpx`/`httpx2` so ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables do not intercept `127.0.0.1` traffic.
4. **Deviations from Phase 0 spec:**
   - `GatewayHarness.__aenter__` and `GatewayHarness.restart` raise `NotImplementedError` as permitted by `PHASE-0-scaffold-and-test-fleet.md`.
   - `pyproject.toml` includes `[tool.mypy.overrides]` for `mcpgw.policy.*` and `mcpgw.provenance.*` ahead of Phase 2/4 submodule creation (emitting only a harmless `mypy` unused-section note in Phase 0).
