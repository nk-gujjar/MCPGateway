# mcpgw: Architecture (v1)

A verifiable MCP gateway. One MCP endpoint in front of every MCP server a client uses.
Status: design draft. Items marked **(verify)** have not been confirmed against current specs or clients.

---

## 1. Purpose, wedge and scope

**Purpose.** The client (for example Claude Desktop) configures one MCP server entry: the gateway. The gateway aggregates all upstream servers, routes calls, enforces policy, tracks run-scoped data provenance, pins tool definitions, and records every decision in a signed, hash-chained evidence log.

**Wedge (what makes it different from existing gateways).**
1. *Verifiable security:* run-scoped provenance and policy, signed evidence, and a reproducible benchmark with published numbers and known bypasses.
2. *Lightweight deployment:* one process on a laptop (stdio entrypoint), the same code in a team container, optional HA mode.

**In scope (v1):** MCP tools; Streamable HTTP and stdio inbound; HTTP and stdio upstreams; identity, policy, inspection, provenance, approvals, evidence, observability, benchmark harness.

**Out of scope:** LLM routing, A2A, hosting arbitrary server workloads, marketplace UI, resources and prompts pass-through (v1 returns empty lists; add later), any guarantee of catching all prompt injection.

## 2. Design principles

1. Deterministic controls first. Decisions on identity, tool, arguments and labels are hard controls. Pattern scanning is advisory.
2. Cheap path first. Decide on metadata before parsing bodies.
3. Fail explicit. Every decision is `allow`, `deny` or `ask`, with a reason code and rule id.
4. Evidence over claims. Every decision is logged and verifiable. Every defense has a benchmark number.
5. Do not depend on protocol sessions. The gateway owns run scope.
6. Small by default. SQLite and a single process out of the box; Postgres and Redis optional.
7. Credential minimal. Client tokens terminate at the gateway and are never forwarded.
8. Pure core. Policy, provenance, inspection and hashing are pure functions with no I/O.

## 3. System context

```
 MCP client                         mcpgw                                   Upstreams
 (Claude Desktop,     stdio or     +----------------------------------+    stdio / HTTP
  Cursor, scripts)    HTTP  ---->  | Edge -> Pipeline -> Router       | -----------------> MCP servers
                                   | Admin API / CLI / read-only UI   |
                                   | Stores: config, runs, pins,      | ---webhook-------> Approver
                                   |         approvals, evidence      |
                                   +----------------+-----------------+
                                                    |
                                                    +--> OpenTelemetry / Langfuse
 Benchmark harness --> replays scenarios against the gateway (off / audit / enforce)
```

Actors: end user, agent runtime (client), platform admin, approver, auditor, upstream servers.

## 4. Components and interfaces

Package layout: `src/mcpgw/{edge,identity,registry,policy,inspect,provenance,pins,creds,approvals,evidence,obs,admin,cli}`.

### 4.1 Edge (`edge/`)
- **Inbound:** Streamable HTTP at `/mcp`; stdio via `mcpgw serve --transport stdio`. In stdio mode stdout carries protocol messages only; logs go to stderr.
- **Upstream interface:**

```python
class Upstream(Protocol):
    alias: str
    async def start(self) -> None: ...
    async def list_tools(self) -> list[ToolDef]: ...
    async def call_tool(self, name: str, arguments: dict, *, meta: dict | None, timeout: float) -> CallResult: ...
    async def health(self) -> Health: ...
    async def close(self) -> None: ...
    on_tools_changed: Callable[[], None]   # set by the registry
```
- `StdioUpstream`: supervised child process; restart with exponential backoff (0.5 s doubling to 30 s; give up after 5 restarts in 10 minutes and mark unhealthy); stderr captured to logs.
- `HttpUpstream`: Streamable HTTP client with per-call timeout and connection reuse.
- Request validation: JSON-RPC shape, max request size (default 1 MiB), per-connection concurrency cap.

### 4.2 Identity and run context (`identity/`)
```python
@dataclass(frozen=True)
class RunContext:
    request_id: str
    trace_id: str
    identity: str
    groups: frozenset[str]
    run_id: str | None
    binding: Literal["strong", "medium", "weak", "none"]
```
- Auth: API key (Phase 2), JWT/OAuth resource-server (Phase 8). Keys are `mcpgw_<id>_<secret>`; store `sha256(secret)` and compare in constant time.
- Run binding sources, strongest first: gateway-issued token (strong, Phase 8); client-supplied `X-MCPGW-Run-Id` header or `_meta["mcpgw/run_id"]` (medium); derived from identity plus an idle window, default 15 minutes (weak).
- Claude Desktop cannot send a run id, so expect weak binding there.

### 4.3 Registry and aggregation (`registry/`)
- Server entry: `alias, transport, command|url, env, timeout_s, trust_tier (high|medium|low), tags, credential_ref`.
- **Namespacing:** exposed name = `alias__tool`. Sanitize with `[^A-Za-z0-9_-] -> _`. If longer than 64 characters, use first 55 characters + `_` + first 8 hex of SHA-1 of the full name. Detect duplicate exposed names at load and fail. Keep a reverse map `exposed -> (alias, original_tool)`. **(verify)** Claude's API restricts tool names to letters, digits, underscore and hyphen, up to 64 characters.
- `tools/list`: merge healthy upstreams, drop quarantined tools, filter by policy, namespace.
- `tools/call`: resolve exposed name, run the pipeline, route.
- Refresh triggers: on connect, on upstream `list_changed`, on interval (default 300 s). A refresh that changes the merged list sends `tools/list_changed` to the client.
- Health: periodic `health()`; unhealthy upstreams leave `tools/list` and return `error.upstream_unavailable`.

### 4.4 Policy engine (`policy/`)
```python
@dataclass(frozen=True)
class Operation:
    method: str                 # "tools/call", "tools/list"
    server: str                 # alias
    tool: str                   # ORIGINAL tool name, not the exposed name
    tags: frozenset[str]
    trust_tier: str

@dataclass(frozen=True)
class Decision:
    verdict: Literal["allow", "deny", "ask"]
    reason: str                 # code from section 8
    rule_id: str | None
    needs_inspection: bool = False

def evaluate_fast(policy: Policy, ctx: RunContext, op: Operation) -> Decision: ...
def evaluate_deep(policy: Policy, ctx: RunContext, op: Operation, facts: DeepFacts) -> Decision: ...
```
- **Fast path:** identity, groups, operation, tags, trust tier, counters. No body parsing. Target under 1 ms.
- **Deep path:** runs when the fast path returns `needs_inspection` or the tool carries a sink tag. `DeepFacts` holds the labels present in the run, flow-check results, inspector findings, and definition-inspector severity.
- Rules are ordered, first match wins, default deny, unregistered tools always denied.
- Modes: `off` (no checks), `audit` (evaluate and log, always allow, mark `would_deny`), `enforce`.
- Policy is versioned YAML, validated with Pydantic (errors carry line numbers). `mcpgw policy check` validates; `mcpgw policy simulate` replays recorded traffic against a new policy.

### 4.5 Inspection (`inspect/`)
Pure functions returning `Finding(rule_id, severity, span, explanation)`. Inspectors:
- **Definition inspector** (Phase 3): hidden instructions, invisible unicode, references to files, keys or other tools, comments, base64 blobs, excessive length.
- **Argument inspector** (Phase 4): secrets, path traversal, URL and email sinks, size anomalies.
- **Result inspector** (Phase 4): injection phrasing, secrets, oversize. Actions: `pass | redact | truncate | quarantine_result`.
Inspectors are advisory inputs to policy. Each ships with precision and recall numbers from the harness.

### 4.6 Provenance (`provenance/`)
See section 9.

### 4.7 Pins (`pins/`)
- Canonical form of a tool definition (name, description, input schema, annotations): sorted keys, NFC-normalized unicode, whitespace collapsed in descriptions, SHA-256.
- Status machine: `pinned -> quarantined` (hash changed) `-> pinned` (approve) or `rejected` (reject). First-seen behavior is configurable: `tofu` (pin, still inspect) or `hold` (quarantine until approved).
- Quarantined tools are hidden from `tools/list` and denied with `deny.pin_mismatch`.

### 4.8 Credential broker (`creds/`) (Phase 8)
- Types: `none`, `static_header`, `oauth_per_user` (stretch), `token_exchange` (stretch).
- Envelope encryption: a data key per secret, encrypted with a key-encryption key (AES-GCM) from environment or a KMS interface. Secrets are redacted in logs and traces. Rotation without restart.
- The client `Authorization` header is never forwarded.

### 4.9 Approvals (`approvals/`)
- `ask` creates an approval record and returns a structured tool error with the approval id; the client retries after approval. Scopes: `call`, `run`, `window`. Approvals expire; one-call approvals are consumed.
- **(verify)** Protocol-level pending or elicitation may replace the retry flow later.

### 4.10 Evidence (`evidence/`)
- Append-only. Record hash = SHA-256 over canonical JSON of the record plus `prev_hash`. Checkpoints (Phase 6) sign `(seq_from, seq_to, last_hash, ts)` with Ed25519.
- No raw arguments or results by default. Optional payload store with retention and access control.

### 4.11 Observability (`obs/`)
OpenTelemetry traces (one span per `tools/call`, child spans for policy, inspection, upstream) and metrics; Langfuse export correlated by run id. Secrets and raw arguments never appear in telemetry.

### 4.12 Admin (`admin/`, `cli/`)
CLI first: `serve`, `validate-config`, `policy check|simulate`, `pins list|diff|approve|reject`, `approvals list|approve|deny`, `evidence tail|verify|export`, `keys init`, `bench run`, `import claude-desktop`. REST admin API and a read-only dashboard in Phase 8. All admin actions are written to the evidence log.

## 5. Request lifecycle

### `tools/call`
1. Edge validates JSON-RPC and size; authenticates.
2. Build `RunContext`; determine run binding.
3. Resolve exposed name to (alias, tool). Unknown or quarantined: deny.
4. Fast-path policy (identity, operation, tags, trust tier, rate, budget).
5. If inspection is needed: argument inspector, fetch run labels, flow checks, deep policy.
6. Decision: `deny` returns an error result; `ask` creates an approval and returns the approval-required error; `allow` continues.
7. Credential broker attaches upstream credentials.
8. Forward with timeout and circuit breaker.
9. Result inspector; apply label rules; pass, redact, truncate or quarantine.
10. Update the run store (labels, counters).
11. Write the evidence record; emit the trace.
12. Return the result.

### `tools/list`
Merge catalogs (cached; invalidated by upstream `list_changed`), compare against pins, drop quarantined, filter by policy for the caller, namespace names.

### Registration and refresh
Connect, list, hash, run definition inspector, apply pin rules, record the event.

## 6. Data model (SQLite default; Postgres in team mode)

```sql
CREATE TABLE tool_pins (
  server TEXT NOT NULL, tool TEXT NOT NULL,
  definition_hash TEXT NOT NULL, definition_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pinned','quarantined','rejected')),
  first_seen TEXT NOT NULL, approved_by TEXT, approved_at TEXT,
  last_finding_severity TEXT,
  PRIMARY KEY (server, tool)
);

CREATE TABLE runs (
  run_id TEXT PRIMARY KEY, identity TEXT NOT NULL,
  binding TEXT NOT NULL, started_at TEXT NOT NULL, last_seen TEXT NOT NULL,
  call_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE run_labels (
  run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  label TEXT NOT NULL, source_server TEXT, source_tool TEXT,
  fingerprints BLOB,              -- hashed shingles, capped
  created_at TEXT NOT NULL
);

CREATE TABLE approvals (
  id TEXT PRIMARY KEY, run_id TEXT, identity TEXT NOT NULL,
  server TEXT NOT NULL, tool TEXT NOT NULL, args_hash TEXT NOT NULL,
  args_preview TEXT, labels TEXT, rule_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  scope TEXT, expires_at TEXT NOT NULL,
  decided_by TEXT, decided_at TEXT
);

CREATE TABLE evidence (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  schema_version INTEGER NOT NULL,
  prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL,
  ts TEXT NOT NULL, request_id TEXT, run_id TEXT, binding TEXT,
  identity TEXT, kind TEXT NOT NULL,       -- 'call' | 'admin' | 'refresh' | 'approval'
  server TEXT, tool TEXT, args_hash TEXT,
  labels TEXT, findings TEXT,
  decision TEXT, reason TEXT, rule_id TEXT, policy_version TEXT, mode TEXT,
  would_deny INTEGER DEFAULT 0, latency_ms REAL
);

CREATE TABLE checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seq_from INTEGER NOT NULL, seq_to INTEGER NOT NULL,
  last_hash TEXT NOT NULL, ts TEXT NOT NULL,
  key_id TEXT NOT NULL, signature BLOB NOT NULL
);

CREATE TABLE credentials (
  id TEXT PRIMARY KEY, type TEXT NOT NULL,
  ciphertext BLOB NOT NULL, wrapped_dek BLOB NOT NULL, key_id TEXT NOT NULL,
  rotated_at TEXT NOT NULL
);
```
Evidence writes use WAL mode with `synchronous=FULL`.

## 7. Configuration

### 7.1 `gateway.yaml`
```yaml
version: 1
mode: enforce                  # off | audit | enforce
listen: { host: 127.0.0.1, port: 8787 }
storage: { url: sqlite:///./mcpgw.db }
identities:
  - { id: local-dev, groups: [engineers], auth: { type: stdio_config } }
  - { id: ci-agent,  groups: [agents],    auth: { type: api_key, key_hash: sha256:abcd... } }
servers:
  - { alias: fs,   transport: stdio, command: npx, args: [-y, "@modelcontextprotocol/server-filesystem", ./testfleet/sandbox], trust_tier: high }
  - { alias: time, transport: stdio, command: uvx, args: [mcp-server-time], trust_tier: high }
  - { alias: web,  transport: stdio, command: uvx, args: [mcp-server-fetch], trust_tier: low }
policy_file: ./config/policy.yaml
pins: { first_seen: tofu, refresh_interval_s: 300 }
runs: { idle_window_s: 900 }
failure_modes: { high: closed, medium: closed, low: open }
```

### 7.2 `policy.yaml`
```yaml
version: 1
defaults: { decision: deny }
tags:                                  # server.tool globs -> tags
  "sink.*": [egress]
  "fs.write_*": [write]
  "fs.delete_*": [destructive]
labels:                                # result labeling
  - { match: { server: fs, tool: "read_*" }, add: [private] }
  - { match: { trust_tier: low },            add: [untrusted] }
rules:
  - id: read-only-fs
    match: { group: engineers, server: fs, tool: "read_*" }
    decision: allow
  - id: destructive-needs-approval
    match: { tag: destructive }
    decision: ask
  - id: trifecta
    match: { tag: egress }
    when: { labels_all: [private, untrusted] }
    decision: deny
  - id: direct-flow
    match: { tag: egress }
    when: { flow_match: true }
    decision: ask
  - id: block-quarantined-inspector
    match: { any: true }
    when: { definition_severity_gte: high }
    decision: deny
limits:
  - { match: { group: agents }, calls_per_minute: 60, calls_per_run: 500, loop_window_s: 60, loop_threshold: 5 }
```
Match keys: `group, server, tool, tag, trust_tier, any`. Globs use `fnmatch`. Policy matches the server alias and original tool name, never the exposed name.

## 8. Reason codes and error mapping

| Code | Meaning |
|---|---|
| `allow.rule` / `allow.audit` | Allowed by rule / allowed in audit mode |
| `deny.default` | No rule matched |
| `deny.rule` | Matched a deny rule |
| `deny.unknown_tool` | Tool not registered |
| `deny.pin_mismatch` | Definition changed, tool quarantined |
| `deny.auth` | Authentication failed |
| `deny.rate_limit`, `deny.budget`, `deny.loop` | Limits |
| `deny.trifecta`, `deny.direct_flow` | Provenance rules |
| `ask.rule`, `ask.flow` | Approval required |
| `error.upstream_timeout`, `error.upstream_unavailable`, `error.failclosed` | Operational |

Denials and errors for `tools/call` return a tool result with `isError=true` and text `[mcpgw] <verdict>: <code> (rule <id>)`. Authentication failures are protocol-level errors that reveal no tool information.

## 9. Provenance model

- **Labels:** `private`, `untrusted`, `sensitive:<class>`, `source:<server>`. Assigned to results by label rules and stored per run.
- **Fingerprints:** for each labeled result, store hashed shingles (12-character windows over normalized text, truncated SHA-256) plus high-entropy tokens (8 or more characters). Raw content is not stored. Cap at 50,000 fingerprints per run.
- **Normalization:** NFKC, lowercase, strip zero-width characters, collapse whitespace. Decode candidates: percent-encoding, base64 (standard and URL-safe, when 16 or more valid characters).
- **Flow check:** for a sink call, fingerprint the normalized and decoded arguments and compute the overlap with the run's labeled fingerprints; `flow_match` is true at or above a threshold (default 0.2 of argument shingles, or any exact high-entropy token).
- **Rule shapes:** trifecta (private + untrusted + egress), direct flow (labeled content in sink arguments), escalation (untrusted result followed by a high-risk tool).
- **Binding strength** is recorded on every decision. Policy may require `strong` for sensitive tools.
- **Known limits (published):** the gateway cannot see model context, so paraphrased flows and channels it does not front are missed. Weak binding can cause cross-run leaks and false positives. Mitigations: conservative defaults, `ask` at low confidence, and a benchmark that reports bypasses.

## 10. Threat model

| Threat | Control | Residual risk |
|---|---|---|
| Tool poisoning in descriptions | Definition inspector, pinning, quarantine | Novel phrasing evades patterns; approval is human |
| Rug pull (definition change) | Hash pin diff, quarantine | Behavior change without a definition change |
| Prompt injection via results | Result inspector, provenance rules, sink policy | Semantic injection; sink controls limit impact |
| Exfiltration through tools | Egress tags, trifecta rule, argument inspection, approvals | Paraphrase, covert channels |
| Gateway compromise / credential theft | Broker, encryption, isolation, no passthrough | Gateway stays a high-value target |
| Confused deputy | Per-client consent, exact redirect matching | Misconfiguration |
| Name shadowing | Namespacing, trust tiers | Low |
| Runaway agent | Rate limits, budgets, loop detection | Bounded, not eliminated |
| Log tampering | Hash chain, signed checkpoints | Key compromise; tail truncation after last checkpoint |
| Denial of service | Limits, timeouts, circuit breakers | Needs fronting infrastructure |

## 11. Deployment topologies

1. **Local:** single process, SQLite, stdio entrypoint launched by Claude Desktop, localhost only.
2. **Team:** container or compose, Postgres, HTTPS, JWT validation, webhook approvals, remote upstreams.
3. **HA:** several stateless replicas behind a load balancer; Postgres plus Redis for runs, counters and approvals; stdio upstreams replaced with remote or sidecar servers (stdio supervisors do not scale horizontally). Evidence: one global chain written under a Postgres advisory lock (documented throughput limit), with per-replica chains as the later alternative.

## 12. Performance and failure behavior

Targets (to validate, then publish measured values): fast path under 1 ms; deep path under 10 ms for 10 KB arguments; total gateway overhead p95 under 15 ms excluding the upstream.

| Failure | high-risk tool | medium | low |
|---|---|---|---|
| Policy engine error | deny (`error.failclosed`) | deny | allow, flagged |
| Run store unavailable | deny flagged sinks; provenance degrades to weak with flag | same | allow, flagged |
| Evidence store unavailable | block | block | buffer in a bounded local queue |
| Upstream down | `error.upstream_unavailable`; circuit opens | same | same |

Circuit breaker defaults: open after 5 failures in 30 s; stay open 20 s; one probe in half-open. Retries only for tools tagged `idempotent`.

## 13. Technology and repository layout

Python 3.12, uv, official MCP Python SDK (pinned), Pydantic v2, httpx, SQLAlchemy (Phase 8), `cryptography` (Ed25519, AES-GCM), OpenTelemetry SDK, Langfuse SDK, pytest, pytest-asyncio, hypothesis, ruff, mypy (strict on `policy/` and `provenance/`). Keep hot-path functions pure so they can move to Rust or Go if measurements demand it.

```
mcpgw/
  src/mcpgw/{edge,identity,registry,policy,inspect,provenance,pins,creds,approvals,evidence,obs,admin,cli}/
  tests/{unit,integration,adversarial,perf}/  tests/data/
  testfleet/{benign,adversarial,sandbox}/
  bench/  config/  docs/
  DECISIONS.md  CHANGELOG.md  README.md
```

Standalone core versus plugin: this design is a standalone core, because plugin extension points differ across gateways and are unverified, and a plugin would conflict with the single-process wedge. Policy, provenance and evidence sit behind clean interfaces so an adapter for another gateway stays possible.

## 14. Claude Desktop integration

- `claude_desktop_config.json` configures local stdio servers only. Remote servers in Claude Desktop are custom connectors and are reached from Anthropic's cloud, so a gateway on localhost cannot be added that way.
- **Path A (stdio):** Desktop launches `mcpgw serve --transport stdio --config <abs path>`.
- **Path B (HTTP via bridge):** run `mcpgw serve --transport http` and add an `npx -y mcp-remote http://127.0.0.1:8787/mcp` stdio entry.
- Remove direct server entries from the Desktop config, or Claude can bypass the gateway.
- Desktop cannot send a run id: expect weak binding. **(verify)** whether `mcp-remote` can pass a custom header.
- Restart Desktop after every config change. On Windows, wrap `npx` with `cmd /c`.

```json
{ "mcpServers": { "mcpgw": {
    "command": "mcpgw",
    "args": ["serve", "--transport", "stdio", "--config", "/abs/path/config/gateway.yaml"] } } }
```
```json
{ "mcpServers": { "mcpgw-http": {
    "command": "npx", "args": ["-y", "mcp-remote", "http://127.0.0.1:8787/mcp"] } } }
```

## 15. Open questions and risks

1. Run-id transport from real clients; how often binding can be strong.
2. Approval UX while a call is pending; elicitation support.
3. Stateless spec details (2026-07-28): header names and semantics; SDK support.
4. Multi-replica evidence chain throughput.
5. stdio upstreams in team deployments (supply-chain risk, scaling).
6. Benchmark validity: separating gateway effect from model behavior.
7. Scope creep into LLM-gateway or registry features.
8. Competitive overlap: re-check agentgateway and ContextForge before each phase.
