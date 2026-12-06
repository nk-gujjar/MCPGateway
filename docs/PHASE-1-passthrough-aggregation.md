# Phase 1: Pass-through aggregation (one endpoint, many servers)

**Prerequisite:** Phase 0 gate passed (`v0.0`). **Tag at gate:** `v0.1`. **Read first:** `README.md`, `ARCHITECTURE.md` (sections 4.1, 4.3, 5, 7.1, 14).

## 1. Goal and non-goals

**Goal:** Claude Desktop sees one MCP server (the gateway) that exposes every upstream tool. Calls reach the right server. Works over stdio (Path A) and HTTP (Path B).

**Non-goals:** no auth, policy, pins, labels or evidence yet. Resources and prompts are not proxied (return empty lists). Document this in the README.

## 2. Deliverables

- `registry/`: Pydantic models and YAML loader.
- `edge/`: `Upstream` interface, `StdioUpstream`, `HttpUpstream`, gateway MCP server, inbound stdio and HTTP.
- Namespacing module with reverse map.
- CLI: `mcpgw serve`, `mcpgw validate-config`.
- `GatewayHarness` implemented.
- `DECISIONS.md` entry on SDK support for the current spec.
- `bench/results/phase-1.json`.

## 3. Tasks

### T1.1 Registry (`registry/`)
```python
class ServerConfig(BaseModel):
    alias: str                       # [a-z0-9][a-z0-9_-]{0,30}; no double underscore
    transport: Literal["stdio", "http"]
    command: str | None = None       # stdio
    args: list[str] = []
    env: dict[str, str] = {}
    url: str | None = None           # http
    timeout_s: float = 30.0
    trust_tier: Literal["high", "medium", "low"] = "medium"
    tags: list[str] = []
```
`validate-config` fails on: duplicate aliases, alias containing `__`, stdio without `command`, http without `url`, unknown keys.

### T1.2 Upstreams (`edge/`)
- `StdioUpstream`: spawn the child with the configured env; connect an SDK client session; capture stderr to logs; on exit, restart with backoff (0.5 s doubling to 30 s; give up after 5 restarts in 10 minutes and mark `unhealthy`).
- `HttpUpstream`: Streamable HTTP client; per-call timeout; reuse connections.
- Both forward `_meta` unchanged, return the upstream result unchanged, and raise typed errors: `UpstreamTimeout`, `UpstreamUnavailable`, `UpstreamError(code, message)`.
- Subscribe to upstream `tools/list_changed`; call the registry's `on_tools_changed` hook.

### T1.3 Namespacing
```python
def expose_name(alias: str, tool: str) -> str:
    raw = f"{alias}__{re.sub(r'[^A-Za-z0-9_-]', '_', tool)}"
    if len(raw) <= 64:
        return raw
    return raw[:55] + "_" + hashlib.sha1(f"{alias}__{tool}".encode()).hexdigest()[:8]
```
Build the reverse map `exposed -> (alias, original_tool)`. If two tools map to the same exposed name, fail at refresh with a clear error naming both.

### T1.4 Gateway server (`edge/gateway.py`)
Use the SDK's low-level server API.
- `list_tools`: concurrently list healthy upstreams (timeout per upstream), namespace, return the union. A failing upstream is skipped and logged, never fatal.
- `call_tool(name, arguments)`: resolve via reverse map; unknown name returns an error result `[mcpgw] deny: deny.unknown_tool`; forward to the upstream with its timeout; map `UpstreamTimeout` to an error result `[mcpgw] error: error.upstream_timeout`, `UpstreamUnavailable` to `error.upstream_unavailable`.
- Registry refresh: on connect, on `list_changed`, and every `refresh_interval_s`. If the merged list changed, send `notifications/tools/list_changed` to the client.
- `list_resources` and `list_prompts` return empty lists.

### T1.5 CLI
```
mcpgw serve --transport stdio|http --config PATH [--host 127.0.0.1] [--port 8787]
mcpgw validate-config --config PATH
```
In stdio mode, nothing but protocol messages on stdout. Logging goes to stderr via the standard `logging` module.

### T1.6 SDK and spec findings (no behavior change)
Inspect the pinned SDK and write to `DECISIONS.md`: does it support the 2026-07-28 spec (stateless transport, required request headers such as method and name)? Which transports? Are there known gaps? List what Phase 2 and Phase 4 will depend on.

### T1.7 Harness
Implement `GatewayHarness` for both transports: subprocess start, readiness wait, client connect, captured stderr, `restart()`.

## 4. Tests

| ID | Layer | Test |
|---|---|---|
| P1-U-01 | unit | `expose_name` for normal, illegal-character and over-64-character names; stable output |
| P1-U-02 | unit | Duplicate exposed names are detected with a clear error |
| P1-U-03 | unit | Config validation rejects each invalid case in T1.1 |
| P1-I-01 | integration (stdio and HTTP) | Merged list equals the union of `fs`, `git`, `memory`, `time`, `collide` tools, all namespaced, no duplicates |
| P1-I-02 | integration | A call to each tool reaches the correct server (check `collide` returns `collide:<tool>` while `fs` returns real data) |
| P1-I-03 | integration | Results through the gateway equal direct results for deterministic tools |
| P1-I-04 | integration | Kill an upstream process mid-session: its tools error cleanly, other servers keep working, and it is restarted |
| P1-I-05 | integration | `flaky` with hangs: calls time out with `error.upstream_timeout`; gateway stays responsive |
| P1-I-06 | integration | `everything` emits `list_changed`; client receives `tools/list_changed` and the new list |
| P1-I-07 | integration | stdio mode: capture stdout; every line parses as a protocol message |
| P1-I-08 | integration | Unhealthy upstream (command not found) is skipped; startup succeeds with the others |
| P1-I-09 | integration | Unknown exposed name returns `deny.unknown_tool` |
| P1-P-01 | perf | Pass-through overhead p50 and p95 vs the Phase 0 baseline, saved to `bench/results/phase-1.json` |

Run P1-I tests parametrized over both transports.

## 5. Claude Desktop check

**Path A (stdio):**
1. Remove the direct `time` and `filesystem` entries. Add the Path A entry from `ARCHITECTURE.md` section 14 (absolute config path). Restart Desktop.
2. Confirm tools appear with `alias__` names (for example `time__get_current_time`).
3. Ask: "What time is it in Tokyo?" Expected: correct answer via the gateway.
4. Ask: "List files in the sandbox, then read notes.txt." Expected: both calls succeed.
5. Ask: "Remember that my test word is banana," then in a new message: "What is my test word?" Expected: memory server round trip works.
6. Ask a two-server task: "Read todo.md and tell me what time it is in London." Expected: both servers used.

**Path B (HTTP):**
1. Start `mcpgw serve --transport http`. Replace the Desktop entry with the `mcp-remote` entry. Restart.
2. Repeat steps 3 and 4.
3. Confirm the gateway logs show each call. Confirm no direct server entries remain in the Desktop config.

## 6. Metrics to record
Pass-through overhead p50 and p95 for `time` and `fs` read; list latency with 5 upstreams; startup time.

## 7. Exit gate
- [ ] All Phase 1 tests green on both transports
- [ ] Desktop checks pass on Path A and Path B
- [ ] SDK findings written in `DECISIONS.md`
- [ ] Overhead recorded and compared with baseline
- [ ] README documents that resources and prompts are not proxied
- [ ] Repo tagged `v0.1`

## 8. Prompt to give the coding tool

> Implement Phase 1 of mcpgw exactly as described in PHASE-1-passthrough-aggregation.md, using ARCHITECTURE.md for context. Write the tests (P1-U-01 to P1-P-01) and make them pass on both stdio and HTTP. Do not add policy, auth or evidence logic. In stdio mode never write anything but protocol messages to stdout. When finished, report what you built, test output, open questions and deviations (also in DECISIONS.md).
