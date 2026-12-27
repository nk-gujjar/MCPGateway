# mcpgw: Architecture (v1.0.1)

A verifiable MCP gateway. One MCP endpoint in front of every MCP server a client uses.

---

## 1. Purpose, wedge and scope

**Purpose.** The client (for example Claude Desktop) configures one MCP server entry: the gateway. The gateway aggregates all upstream servers, routes calls, enforces policy, tracks run-scoped data provenance, pins tool definitions, and records every decision in a signed, externally anchored, hash-chained evidence log.

**Wedge (what makes it different from existing gateways).**
1. *Verifiable security:* run-scoped provenance and policy, signed & externally anchored evidence, and a reproducible MCPSecBench + concurrent load benchmark with published confidence intervals and documented bounds.
2. *Lightweight deployment:* one process on a laptop (stdio entrypoint), the same code in a team container or Helm chart, optional HA mode with Redis & Postgres.
3. *Native MCP 2026-07-28 + handshake dual-era support:* `mcp==2.3.0` dual-era `Server` supporting both handshake-era sessions (`2025-03-26` / `2025-11-25`) and `2026-07-28` stateless HTTP envelopes (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `subscriptions/listen`, `listen.stateless_http: true`).

**In scope (v1.0.1):** MCP tools; Streamable HTTP (stateful & stateless `2026-07-28`) and stdio inbound; HTTP (with SSRF/DNS-rebinding/TLS pinning) and stdio upstreams; identity/RBAC (`identity`, `group`, `role`), API-key lifecycle & Redis-backed/in-memory `jti` revocation, auto-sink tagging + `mcpgw doctor`, policy tooling & hot reload, sampling/elicitation/resource/prompt surface guards, provenance (including cross-call fragment buffer & optional async semantic judge with bounded TTL buffer), approvals (CLI/Slack/Admin UI), externally anchored evidence with prune-safe baseline verification, SIEM OTLP export, observability, and benchmark harness.

**Out of scope:** LLM routing, A2A, hosting arbitrary server workloads, marketplace UI, full resource/prompt pass-through (guarded and denied explicitly with reason codes), any guarantee of catching all semantic prompt injection without the optional judge tier.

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
- **Inbound:** Streamable HTTP at `/mcp` (`stateless_http` / `json_response` configurable; native `2026-07-28` dual-era envelope + `subscriptions/listen` support); stdio via `mcpgw serve --transport stdio`. In stdio mode stdout carries protocol messages only; logs go to stderr.
- **Upstream interface (`edge/upstream.py`, `edge/network.py`):**
  - `StdioUpstream`: supervised child process; strips `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, `LANGFUSE_SECRET_KEY`; restart with exponential backoff (0.5 s doubling to 30 s; give up after 5 restarts in 10 minutes and mark unhealthy); stderr captured to logs.
  - `HttpUpstream`: Streamable HTTP client with per-call timeout, connection reuse, `follow_redirects=False`, SSRF & DNS-rebinding protection (`validate_upstream_url` blocking private, link-local/`169.254.0.0/16`, multicast, and non-literal loopback resolution), and `verify_tls` / `ca_bundle_path` / `tls_pin_sha256` leaf/SPKI pinning.
  - **Server-initiated & non-tool surface guards:** `ClientSession` attaches guarded `sampling_callback` and `elicitation_callback` rejecting `sampling/createMessage` and `elicitation/create` (`deny.sampling_blocked`, `deny.elicitation_blocked`) with evidence logging. `resources/read` and `prompts/get` are explicitly denied (`deny.resources_disabled`, `deny.prompts_disabled`) and logged.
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
- Auth: API key (`mcpgw_<id>_<secret>`, SHA-256 constant-time with `secondary_key_hashes` rotation, `expires_at`, and `revoked`), OAuth 2.1 JWT (`RS256`/`ES256`/`EdDSA`), and RBAC `groups` + `roles` on `IdentityRecord`/`RunContext`.
- Run binding sources, strongest first: gateway-issued HMAC token (`strong`, revocable by `jti` via `POST /control/run-tokens/revoke`); client-supplied `X-MCPGW-Run-Id` or `_meta["mcpgw/run_id"]` (`medium`); derived from identity plus `idle_window_s` (`weak`).
- Claude Desktop cannot send a run id over stdio, so configure tight `idle_window_s` or use HTTP + `mcp-remote` with strong run tokens for concurrent tasks.

### 4.3 Registry and aggregation (`registry/`)
- Server entry: `alias, transport, command|url, env, timeout_s, trust_tier (high|medium|low), tags, credential_ref, headers, headers_env, allow_redirects, max_redirects, ssrf_protection, allow_private_networks, allow_loopback, verify_tls, ca_bundle_path, tls_pin_sha256`.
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
- **Auto-sink default & RBAC:** `defaults.auto_tag_sinks: true` classifies untagged tools with write/egress/destructive/execute-like names as sinks so trifecta/flow protections cannot be silently skipped. Rules match `identity`, `group`, `role`, `server`, `tool`, `tag`, `trust_tier`, and `any`.
- Policy is versioned YAML validated with Pydantic (1-based line numbers). Tooling: `mcpgw policy check|lint|test|audit-report|simulate`, `mcpgw doctor`, plus zero-restart hot reload (`SIGHUP`, mtime watcher, `POST /admin/api/policy/reload`).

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

### 4.8 Credential broker & remote HTTP auth (`creds/`, `edge/network.py`) (Phase 8+)
- Types: `none`, `static_header` (single or multi-header map via `put_static_headers`), `oauth_per_user` (stretch), `token_exchange` (stretch).
- Envelope encryption: a data key per secret, encrypted with a key-encryption key (AES-GCM) from environment or a KMS interface. Secrets are redacted in logs and traces. Rotation without restart. `has_credential()` checks existence without decrypting; `resolve_headers(strict=True)` fails loudly with `KeyError` / `error.upstream_auth` when missing.
- Outbound header precedence on `HttpUpstream`: strip inbound `authorization`, `proxy-authorization`, `cookie`, and `x-mcpgw-run-token` → apply non-secret `headers` → apply `headers_env` (raising `error.upstream_auth` if unset/empty) → apply brokered `credential_ref`. Upstream `401`/`403` responses log a secret-free warning.
- Redirect & SSRF controls: `SameOriginRedirectTransport` follows method/body-preserving `307`/`308` redirects only within the exact `(scheme, host, port)` origin (re-running SSRF/DNS validation per hop, up to `max_redirects`). `validate_upstream_url()` unwraps RFC 6052 well-known NAT64 (`64:ff9b::/96`) and IPv4-mapped IPv6 addresses so DNS64 networks can reach public IPv4 hosts while still blocking embedded loopback, private, and link-local addresses.
- `mcpgw creds set` accepts `--value-stdin`, repeatable `--set-header "Name: Value"`, repeatable `--set-header-env "Name=ENV_VAR"`, and `--headers-json-stdin`, preserving `postgresql://` URLs via `_resolve_storage_target()`.

### 4.9 Approvals (`approvals/`)
- `ask` creates an approval record and returns a structured tool error with the approval id; the client retries after approval. Scopes: `call`, `run`, `window`. Approvals expire; one-call approvals are consumed.
- **(verify)** Protocol-level pending or elicitation may replace the retry flow later.

### 4.10 Evidence (`evidence/`)
- Append-only canonical JSON SHA-256 hash chain (`prev_hash`/`record_hash`). Ed25519 checkpoints sign `(seq_from, seq_to, last_hash, ts)`.
- **External checkpoint anchoring (`evidence/anchors.py`):** Checkpoints push to `file` (fsynced append-only witness), `webhook` (HMAC-signed), or `s3_object_lock` (WORM retention), defeating post-checkpoint DB tail truncation (`mcpgw evidence verify --anchor ...`).
- **SIEM export & retention:** `mcpgw evidence export --format jsonl|otlp` and `mcpgw evidence prune --retention-days N`.

### 4.11 Observability (`obs/`)
OpenTelemetry traces (`mcpgw.tools.call`, `mcpgw.policy`, `mcpgw.inspect`, `mcpgw.upstream`) and metrics; Langfuse OTLP export correlated by `run_id` when `observability.langfuse_enabled: true` is set in config. `tools/call` spans export scrubbed metadata (`server`, `tool`, `args_hash`, `mode`, `decision`, `reason`, `rule_id`, `labels`, `findings`, `gateway_ms`, `upstream_ms`). Inbound `deny.auth` failures, upstream startup/auth errors, pin quarantines, and admin actions are recorded in the evidence log / stderr rather than Langfuse spans. Secrets and raw arguments never appear in telemetry.

### 4.12 Admin (`admin/`, `cli/`)
CLI (`serve`, `validate-config`, `doctor`, `policy check|lint|test|audit-report|simulate`, `pins list|diff|approve|reject`, `approvals list|approve|deny`, `evidence verify|tail|export|prune`, `keys init|new-apikey|rotate-apikey|revoke-apikey`, `creds set|list|rotate-kek`, `bench run|record|replay|load`, `import claude-desktop`) and CSP-hardened `/admin/` UI supporting live approval decisions and policy reload. When HTTP auth is enabled, `/admin/` defers `/admin/api/overview` until a Bearer token is entered (avoiding spurious `deny.auth` entries on page load). `/admin/api/overview` includes `policy_version`, `tool_count`, and `tools`; `/admin/api/decisions` includes `request_id`, `args_hash`, `labels`, `findings`, `policy_version`, and `mode`; `/admin/api/health` includes non-secret `auth_mode` and `auth_status`; and `record_auth_failure(path=...)` records the sanitized rejected HTTP path in `tool`. `mcpgw doctor` additionally flags plaintext auth headers in `headers:`, unset `headers_env` variables, and missing `credential_ref` entries. All admin actions write to the evidence log.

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
# load_config() expands ${VAR} and ${VAR:-default} in YAML string values
# (failing with ConfigError when a required ${VAR} is unset or empty).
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
Match keys: `identity, group, role, server, tool, tag, trust_tier, any`. Globs use `fnmatch`. Policy matches the server alias and original tool name, never the exposed name.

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
| `error.upstream_timeout`, `error.upstream_unavailable`, `error.upstream_auth`, `error.ssrf_blocked`, `error.tls_pin_mismatch`, `error.failclosed` | Operational, auth & network security |

Denials and errors for `tools/call` return a tool result with `isError=true` and text `[mcpgw] <verdict>: <code> (rule <id>)`. Authentication failures are protocol-level errors that reveal no tool information.

## 9. Provenance model

- **Labels:** `private`, `untrusted`, `sensitive:<class>`, `source:<server>`. Assigned to results by label rules and stored per run.
- **Fingerprints:** for each labeled result, store hashed shingles (12-character windows over normalized text, truncated SHA-256) plus high-entropy tokens (8 or more characters). Raw content is not stored. Cap at 50,000 fingerprints per run.
- **Normalization:** NFKC, lowercase, strip zero-width characters, collapse whitespace. Decode candidates: percent-encoding, base64 (standard and URL-safe, when 16 or more valid characters).
- **Flow check:** for a sink call, fingerprint the normalized and decoded arguments and compute the overlap with the run's labeled fingerprints; `flow_match` is true at or above a threshold (default 0.2 of argument shingles, or any exact high-entropy token).
- **Rule shapes:** trifecta (private + untrusted + egress), direct flow (labeled content in sink arguments), escalation (untrusted result followed by a high-risk tool).
- **Binding strength** is recorded on every decision. Policy may require `strong` for sensitive tools.
- **Split-call fragment buffer (KB-02 mitigation):** `runs.fragment_buffer_enabled: true` retains a rolling bounded window of egress argument leaf fields per run (`run_fragments` / Redis) and runs `check_fragmented_flow` across consecutive calls.
- **Optional async semantic / LLM judge tier (KB-01 mitigation):** Off by default (`inspection.semantic_judge_enabled: false`); asynchronously scores paraphrased private-to-egress flows via an OpenAI-compatible endpoint or `LocalConceptSemanticJudge`.
- **Known limits (published):** see `docs/KNOWN_BYPASSES.md`.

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

Measured on `v1.0.0` (unchanged hot path in `v1.0.1`): added per-call latency `0.350 ms` p50 / `0.920 ms` p95 across 45 attack scenarios; SQLite stateless HTTP load sustains `239–287 RPS` (`9.15 ms` p99 at 500 concurrent clients, `95.4 MB` RSS, `0` errors).

| Failure | high-risk tool | medium | low |
|---|---|---|---|
| Policy engine error | deny (`error.failclosed`) | deny | allow, flagged |
| Postgres / SQLite RunStore down | deny sinks & fail-closed tiers (`error.failclosed`) | same | degrade to weak, flagged |
| Redis down (HA mode) | deny sinks & rate-limited high/medium tiers (`error.failclosed`) | same | fall back to per-replica snapshot, flagged |
| Evidence store down | block pre-flight (`error.failclosed`) | block | buffer up to 1,000 rows in local deque |
| Upstream hang / timeout | cancel call after `timeout_s`, `error.upstream_timeout`, increment breaker | same | same |
| Upstream down | `error.upstream_unavailable`; circuit opens | same | same |
| Large results | truncate/redact/quarantine at `max_result_chars` (`32 KiB` default) | same | same |
| Streaming & cancellation | SSE responses bounded per call; client cancel aborts upstream task | same | same |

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
