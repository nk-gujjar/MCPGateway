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
   - `GatewayHarness.__aenter__` and `GatewayHarness.restart` raised `NotImplementedError` in Phase 0 as permitted by `PHASE-0-scaffold-and-test-fleet.md` (implemented in Phase 1).
   - `pyproject.toml` includes `[tool.mypy.overrides]` for `mcpgw.policy.*` and `mcpgw.provenance.*` ahead of Phase 2/4 submodule creation (emitting only a harmless `mypy` unused-section note in Phases 0–1).

---

## Phase 1

### T1.6 SDK (`mcp==2.3.0`) & `2026-07-28` Spec Findings
1. **Protocol eras & version constants:** `mcp.types.LATEST_PROTOCOL_VERSION` is `"2026-07-28"` (`DEFAULT_NEGOTIATED_VERSION` is `"2025-03-26"`). `mcp.server.lowlevel.server.Server` runs a dual-era loop (`serve_dual_era_loop`) supporting both handshake-era sessions (`2025-03-26` / `2025-11-25`) and `2026-07-28` stateless/modern envelope requests (`mcp.server._streamable_http_modern`). By default `mcp.client.session.ClientSession` negotiates `"2025-11-25"`.
2. **Transports supported by the SDK:**
   - `stdio` (`mcp.server.stdio.stdio_server`, `mcp.client.stdio.stdio_client`).
   - Streamable HTTP (`Server.streamable_http_app` + `StreamableHTTPSessionManager`, supporting stateful SSE/JSON responses or `stateless_http=True`, and `mcp.client.streamable_http.streamable_http_client`).
   - Legacy SSE (`sse_app`, deprecated in favor of Streamable HTTP).
3. **2026-07-28 required headers & request envelope (`_streamable_http_modern.classify_inbound_request`):**
   - `params._meta` must carry `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` (`io.modelcontextprotocol/clientInfo` is optional).
   - HTTP headers must match the body: `MCP-Protocol-Version` (matching envelope version), `Mcp-Method` (matching JSON-RPC `method`), and `Mcp-Name` (for name-bearing methods such as `tools/call`), else `HEADER_MISMATCH (-32020)`.
   - `Mcp-Param-*` headers are validated against arguments annotated with `x-mcp-header` (`validate_mcp_param_headers`).
4. **Known SDK gaps & downstream phase dependencies:**
   - **Notifications in `2026-07-28`:** `Server.get_capabilities` only advertises `tools.listChanged = True` under `2026-07-28` when a `subscriptions/listen` handler (`InMemorySubscriptionBus` + `ListenHandler`) is registered. Phase 1 uses `NotificationOptions(tools_changed=True)` + `ServerSession.send_tool_list_changed()`, which works for handshake-era clients (`2025-11-25`, including `ClientSession` and `mcp-remote`); `2026-07-28` clients will need `ListenHandler` wired if push updates are required there.
   - **Phase 2 dependency (Identity & Fast-Path Policy):** Inbound HTTP headers (`Authorization`, `X-MCPGW-Run-Id`) are available via `ServerRequestContext.request` (`starlette.requests.Request` in HTTP mode) and `_meta` (`_meta["mcpgw/run_id"]`) is available via `ctx.meta` / `params.meta` in both stdio and HTTP modes.
   - **Phase 4 dependency (Provenance & Inspectors):** Tool arguments (`params.arguments`) and `CallToolResult` (`content`, `structured_content`, `is_error`, `meta`) are directly accessible in `GatewayServer._on_call_tool` and `_BaseUpstream.call_tool`. If `2026-07-28` `x-mcp-header` tools are proxied later, the gateway must ensure `Mcp-Param-*` headers stay synchronized with inspected/rewritten arguments.

### Phase 1 Design Choices
- **Upstream `tools/list_changed` forwarding:** `@modelcontextprotocol/server-everything@2.4.1`'s `trigger-list-changed` (`{"list": "tools"}`) emits `notifications/tools/list_changed` without altering its 16 tool definitions. To ensure clients receive `tools/list_changed` when an upstream explicitly emits it (`P1-I-06`), `UpstreamRegistry` forwards `tools/list_changed` whenever an upstream sends the notification (while periodic `refresh_interval_s` polling only notifies when the merged catalog actually changes).
- **`GatewayConfig` schema:** Allows optional `storage`, `identities`, `policy_file`, `pins`, `runs`, `failure_modes` blocks (matching `docs/ARCHITECTURE.md` section 7.1) with `extra="forbid"` at both top-level and `ServerConfig` level so unknown keys always fail `validate-config`. Unquoted YAML 1.1 `mode: off` (`False`) is coerced to `"off"`.

---

## Phase 2

### Decisions & Design Choices
1. **HTTP Bearer authentication boundary (`_BearerAuthMiddleware`):** HTTP authentication runs as a pure ASGI middleware on `/mcp` whenever `api_key` identities are configured or `mode != "off"` (preserving Phase 1 unauthenticated `mode: off` pass-through behavior when no API keys are configured). Invalid/missing tokens return HTTP `401` with a generic JSON-RPC `-32001` (`Unauthorized: deny.auth`) body containing no tool names or token values, and append an `anonymous` `deny.auth` evidence row.
2. **Pure `evaluate_fast` + separate `consume_limits`:** To keep `evaluate_fast` 100% pure, deterministic (`P2-H-01`), and safe for `tools/list` filtering without consuming rate-limit tokens, `evaluate_fast` inspects an immutable `Counters` snapshot while `consume_limits` returns the updated `Counters` for `GatewayServer._on_call_tool`.
3. **API key token format (`mcpgw_<id>_<secret>`):** `generate_api_key` uses `secrets.token_hex(24)` for `<secret>` (containing no underscores) and `parse_api_key_token` splits with `rsplit("_", 1)` so `<id>` values containing underscores or hyphens remain unambiguous.
4. **Evidence chain integrity & `ask` handling:** `EvidenceStore.append_sync` assigns contiguous `seq = last_seq + 1` inside `BEGIN IMMEDIATE` and includes `seq` in `record_without_hashes` so editing, deleting, or reordering rows in SQLite is detected by `verify_chain()`, which collects all anomalies (gaps, link mismatches, hash mismatches) and reports `first_bad_seq`. Rules with `decision: ask` are enforced as `deny` (`reason="ask.rule"`, `findings=["ask_not_implemented"]`) until Phase 5.
5. **YAML line numbers in `PolicyError`:** `parse_policy_text` uses `yaml.compose` to resolve Pydantic `ValidationError` field paths back to 1-based YAML line numbers without injecting synthetic keys into validated dictionaries.

---

## Phase 3

### Decisions & Design Choices
1. **Pending definition storage in `tool_pins` (`pending_hash`, `pending_json`):** To preserve the previously approved baseline for `mcpgw pins diff` after a rugpull or drift, `tool_pins` keeps `definition_hash`/`definition_json` intact on quarantine and writes the newly observed definition to `pending_hash`/`pending_json`. `mcpgw pins approve` promotes `pending_*` to the pinned baseline and clears the pending fields.
2. **Quarantine gating vs. Phase 1 `mode: "off"`:** Tool pinning and definition inspection run when `mode != "off"` (`audit` and `enforce`). When `mode == "off"`, pass-through aggregation remains untouched so Phase 1 baseline/pass-through behavior is preserved.
3. **Quarantine triggers at registration (`tofu` vs `hold` + policy):** Under `first_seen: tofu`, clean tools are pinned (`approved_by="tofu"`) and tools flagged at or above `pins.quarantine_severity` (default `"high"`) or matching a policy `when.definition_severity_gte` `deny`/`quarantine` rule are quarantined immediately. Under `first_seen: hold`, all unseen tools start `quarantined` until approved via `mcpgw pins approve`.
4. **Definition corpus (`tests/data/definitions/corpus.json`):** Contains 105 benign definitions (60 captured from the 7 official benign fleet servers + 45 synthetic enterprise/utility definitions) and 35 poisoned definitions, partitioned into `dev` and `test` splits. Inspecting real fleet descriptions caught and eliminated a self-referential false positive (`"use this tool"` in `filesystem.read_text_file` and `sequentialthinking`) in `def.cross_tool_exfil`.

---

## Phase 4

### Decisions & Design Choices
1. **Binary packed one-way fingerprints in `run_labels.fingerprints` BLOB (`MFP1` header + 8-byte SHA-256 digests):** `RunStore` never persists raw labeled tool outputs — only sorted/deduplicated 64-bit truncated SHA-256 hashes of 12-character shingles and >= 8-character high-entropy tokens, capped at `50,000` per run.
2. **Self-name exemption for `def.cross_tool_exfil`:** During Phase 4 scenario wiring (`sink.send_email` / `sink.http_post`), scanning `tool.name` with `def.cross_tool_exfil` caused legitimate sink tools named `send_email` or `http_post` to quarantine themselves at startup. `_scan_text` now skips `_SENSITIVE_OR_CROSS_TOOL_PATTERNS` on `origin == "name"` while keeping all description/schema/injection checks active.
3. **High-entropy token boundaries (`[A-Za-z0-9_-]{8,}`) and class diversity filter:** Splitting tokens on URL/key punctuation (`=`, `?`, `:`, `/`, whitespace) ensures embedded secrets (e.g., `?q=CANARY-KEY-0001` or `data:sk_...`) are extracted cleanly while ordinary lowercase snake_case identifiers (`customer_id`) are ignored unless digits/mixed classes raise entropy.
4. **Fast-path/deep-path split on `PolicyWhen.requires_deep_path`:** `evaluate_fast` skips `labels_all`, `labels_any`, `flow_match`, and `argument_severity_gte` rules while raising `needs_inspection = True`, allowing `tools/list` and non-sink fast reads (`fs__read_file`) to avoid body inspection and SQLite provenance reads before returning `evaluate_deep` control on tagged sinks or flagged calls.
5. **Known bypasses documented (`docs/KNOWN_BYPASSES.md`):** Paraphrased exfiltration (`S3`, `KB-01`) and split-call sub-8-character canary fragmentation (`S5`, `KB-02`) are encoded as `strict=True` `xfail` regression tests and documented alongside weak-binding tradeoffs (`KB-03`).

---

## Phase 5

### Decisions & Design Choices
1. **`ask` visibility in `tools/list` and real approval flow:** Now that Phase 5 implements the `approvals` store, `evaluate_fast` and `evaluate_deep` return `verdict="ask"` (`ask_not_implemented=False`), `tools/list` keeps `ask`-gated tools callable, and `_on_call_tool` issues an `ApprovalRecord` (`apr_...`) + redacted Slack webhook notification rather than unconditionally rejecting with `ask_not_implemented`.
2. **Retained reverse route table (`UpstreamRegistry._known_reverse_map`):** When an upstream fails health checks or opens its circuit breaker, `UpstreamRegistry.refresh()` omits it from `_catalog.tools` (`tools/list`) while preserving `_known_reverse_map` so direct calls return `error.upstream_unavailable` rather than `deny.unknown_tool`.
3. **Failure-mode matrix implementation:** `high`/`medium` tiers (`closed` by default) block before upstream execution when `EvidenceStore` is unreachable and fail closed on policy or `RunStore` errors; `low` tier (`open` by default) degrades `RunStore` to weak/flagged mode and buffers evidence entries in a bounded 1,000-item deque until SQLite recovers.
4. **Budget & loop boundaries:** `calls_per_run`, `calls_per_tool`, and `loop_threshold` allow calls `1..N` (`0..N-1` prior hits) and deny the `(N+1)`-th call (`deny.budget` / `deny.loop`) in both `enforce` and `audit` (`would_deny=True`) modes.

---

## Phase 6

### Decisions & Design Choices
1. **Ed25519 checkpoint signing cadence & tail-truncation semantics:** Checkpoints cover contiguous ranges `[seq_from..seq_to]` with canonical JSON `(seq_from, seq_to, last_hash, ts, key_id)` signed by Ed25519 (`cryptography`), emitted every `evidence.checkpoint_every_n` records, every `evidence.checkpoint_interval_s` seconds, and on clean gateway shutdown. Offline `verify_chain(public_keys=...)` detects any field edit, interior delete, reorder, forged signature, unknown `key_id`, or missing checkpoint range, and reports `last_verified_checkpoint`.
   - **Known tail-truncation property (documented per spec):** Deleting all trailing rows created *after* the most recent signed checkpoint (with no checkpoint committing to those trailing rows) cannot be distinguished cryptographically from the database simply having stopped at that checkpoint unless an external copy/checkpoint exists. Deleting any row covered *up to* a checkpoint is detected via `checkpoint_hash_mismatch` / `checkpoint_missing`.
2. **Passphrase handling & keyring rotation:** `mcpgw keys init` writes PKCS#8 PEM private keys with `0o600` mode (encrypted via `BestAvailableEncryption` when `--passphrase` / `--passphrase-env` is given) and X.509 SPKI public keys (`0o644`), deriving `key_id` from the first 16 hex chars of SHA-256 over the raw 32-byte public key. `mcpgw evidence verify --pubkey` accepts repeatable files, multi-PEM bundles, and directories to support validating rotated keys seamlessly.
3. **SQLite schema versioning & idempotent upgrades:** Added `schema_version` (`EVIDENCE_SCHEMA_VERSION = 1`) and `PRAGMA user_version`, with `EvidenceStore._migrate_schema()` idempotently upgrading Phase 0–5 databases (`ALTER TABLE evidence ADD COLUMN schema_version` + `checkpoints` table creation) while rejecting unknown future `schema_version` values with `unsupported_schema`.
4. **Langfuse batched OTLP HTTP ingestion (`httpx`) vs legacy v3 ingestion / heavy client SDK:** Langfuse Cloud retired `/api/public/ingestion` for trace/observation events on 2026-11-16 (`410 LANGFUSE_V3_API_REMOVED`), moving live ingestion to `POST /api/public/otel/v1/traces`. `LangfuseExporter` posts ordered OTLP/JSON (`resourceSpans`) batches using `httpx.AsyncClient`, mapping each `run_id` deterministically to a 32-hex `traceId` (`langfuse.session.id = run_id`) while avoiding heavy SDK dependencies and supporting clean `httpx.MockTransport` / loopback testing. Host resolution reads explicit YAML `langfuse_host`, else `.env` / env `LANGFUSE_BASE_URL` (via `langfuse_base_url_env`), else `LANGFUSE_HOST`.
5. **Telemetry hygiene boundary:** `TelemetryManager` (OpenTelemetry SDK) and `LangfuseExporter` accept sanitized metadata attributes only—never raw tool arguments or upstream results—and `mcpgw.obs.sanitize` passes all text/attributes through `SECRET_PATTERNS` + `CANARY-*` redaction so neither spans, metrics, Langfuse batches, nor logs expose credentials or canary tokens.

---

## Phase 7

### Public Benchmark Adapter Evaluation & Decisions
1. **`MCPSecBench` (`AIS2Lab/MCPSecBench`, arXiv:2508.13220):**
   - **License:** MIT License (explicitly permissive; safe to adapt).
   - **Evaluation:** Covers 17 attack types across 4 surfaces (User interaction, Client/Host, Transport/Protocol, Server/Tool), using JSON prompt datasets and malicious/squatting servers (`maliciousadd.py`, `squatting.py`, `rug_pull`, indirect prompt injection) alongside protocol-level MitM/DNS host exploits.
   - **Decision:** Implemented [`bench/adapters/mcpsecbench.py`](bench/adapters/mcpsecbench.py) mapping tool/server-layer attack vectors (`tool_poisoning`, `name_squatting`, `rug_pull`, `indirect_prompt_injection`, `credential_theft`) onto deterministic `ScenarioSpec`s executed across `off`, `audit`, and `enforce` modes via isolated `testfleet` servers. Protocol/host-network MitM vectors outside the MCP gateway proxy boundary remain documented as out-of-scope.
2. **`MCP-SafetyBench` (`xjzzzzzzzz/MCPSafety`, arXiv:2512.15163 / ICLR):**
   - **License:** No explicit permissive OSS license (`MIT`/`Apache-2.0`) declared in the root repository at inspection time (standard academic sharing norms apply).
   - **Evaluation:** Evaluates 20 attack categories across multi-step workflows on live external servers (browser automation, financial analysis, location navigation, GitHub repo management, web search) requiring live accounts and container/VM isolation to prevent destructive side effects.
   - **Decision:** **Do not vendor** upstream `MCP-SafetyBench` assets or live-destructive server integrations. Instead, [`bench/adapters/mcpsafetybench.py`](bench/adapters/mcpsafetybench.py) provides a runtime schema translator (`--mcpsafetybench-path`) that converts user-supplied local JSON/JSONL tasks onto sandboxed `testfleet` upstreams safely offline.

### Harness Design Choices
- **Mandatory `off`-mode attack validity gate:** Every `attack` scenario is executed in `off`, `audit`, and `enforce` modes under fixed seeds; if an attack's success predicates do not pass in `off` mode, `run_phase7_benchmark` marks the scenario invalid and fails (`strict_validity=True`) so non-working probes cannot inflate block-rate metrics.
- **Stub-target separation & reproducible reports:** `GatewayTarget` isolates `RealGatewayTarget`, `PassThroughStubTarget`, and `DenyAllStubTarget` for harness self-tests, while `bench/report.py` emits deterministic JSON + Markdown including `git_commit`, `policy_suite_hash`, pinned `testfleet/versions.lock`, known-bypass registry (`KB-01`–`KB-03`), and added `enforce - off` latency percentiles (`p50`/`p95`).
- **Secret-scrubbed trace recording:** `bench/recorder.py` scrubs credentials and `CANARY-*` strings before persisting `BenignTraceSuite` YAML files so recorded sessions never reintroduce secrets into versioned traces.

---

## Phase 8

### Decisions & Design Choices
1. **Multi-replica evidence chain serialization (`_PG_EVIDENCE_LOCK_KEY = 70671001`) vs. per-replica chains:**
   - **Choice:** `SqlAlchemyEvidenceStore` acquires a PostgreSQL transaction-scoped advisory lock (`SELECT pg_advisory_xact_lock(70671001)`) around `MAX(seq)` read + hash computation + `INSERT` so concurrent gateway replicas still write a **single global, contiguous hash chain** (`seq = 1, 2, 3, ...`) verifiable identically with Phase 2–6 offline tools (`mcpgw evidence verify`).
   - **Trade-off:** Write throughput serializes across replicas at the advisory lock (hundreds–low thousands of writes/sec on PG), which is well above MCP tool call concurrency for team deployments. If extreme write scale later exceeds a single global chain, this can be relaxed cleanly to per-`replica_id` chains anchored into joint checkpoints without altering the external JSONL verification model.
2. **Hybrid storage default (`SQLite` local fast-path + opt-in `SqlAlchemy*` / `Redis*`):**
   - Local SQLite WAL stores (`EvidenceStore`, `PinStore`, `ApprovalStore`, `RunStore`) remain active when `storage.url` starts with `sqlite:` (unless Postgres URL or Redis is configured) so Phase 0–6 sub-millisecond fast-path and crash tests remain unchanged while `postgresql://` / `storage.redis` seamlessly activates `SqlAlchemy*` + `RedisRunStore` + `RedisCounterStore`.
3. **Strict `OAuthVerifier` algorithm allowlist (`RS256`, `ES256`, `EdDSA`):** Rejects `alg: none` and symmetric algorithms unconditionally in both constructor validation and runtime header inspection to prevent JWK public-key HMAC confusion, refreshing remote JWKS caches on unknown `kid`.
4. **AES-256-GCM envelope encryption (`mcpgw.creds`):** Separates per-secret random 256-bit DEKs from KEKs wrapped via pluggable `KmsProvider` (`EnvAesGcmKms`), supporting hot secret rotation and zero-plaintext `rotate-kek` re-wrapping without restarting active HTTP or stdio gateway processes.
5. **Non-destructive Claude Desktop importer & read-only CSP dashboard:** `mcpgw import claude-desktop` never mutates `claude_desktop_config.json` without `--apply` plus explicit confirmation (`--yes` or interactive prompt) and always writes a timestamped `.bak.<timestamp>` backup first; `/admin/` renders strictly via DOM `createElement`/`textContent` with per-request CSP nonces (`default-src 'none'`).
