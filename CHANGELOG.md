# Changelog

All notable changes to `mcpgw` are documented in this file.

## [1.0.1] - Dynamic Versioning, HA Hardening & Evidence Pruning Integrity
- **Dynamic package versioning:** Read runtime version dynamically from `mcpgw.__version__` in `admin/api.py`, `edge/gateway.py`, and `evidence/store.py`; synced docs and Helm chart to `1.0.1`.
- **Verifiable evidence pruning:** `EvidenceStore.prune_older_than()` now deletes only a contiguous prefix and atomically records `(pruned_through_seq, pruned_through_hash)` in `evidence_meta` so `verify_chain()` continues verifying remaining rows and historical checkpoints without false gaps or link mismatches.
- **HA multi-replica hardening:** Added `RedisJtiRevocationStore` wired into `open_gateway_stores()` / `GatewayServer` for cross-replica run-token `jti` revocation; made `RedisRunStore` fingerprint merging atomic via `WATCH`/`MULTI` (with lock fallback for non-pipelined doubles); offloaded Redis counter/JTI checks and S3 Object Lock uploads via `asyncio.to_thread()`; widened `RunStore` error handling in `GatewayServer` for Postgres/Redis failures.
- **Memory & privacy hygiene:** Replaced unbounded `_semantic_excerpts` and `_fragment_fallback` dicts in `GatewayServer` with LRU+TTL `_BoundedRunBuffer` cleared on shutdown.
- **SSRF & packaging:** Added default-on SSRF validation (`ssrf_protection`, `allow_private_networks`, `allow_loopback`) to `WebhookAnchor` and `OpenAICompatibleSemanticJudge` when no custom client is injected; declared `httpx2>=2.18.0` and optional `[s3]` (`boto3>=1.34`) in `pyproject.toml`; updated Helm chart (`DATABASE_URL`/`REDIS_URL` secrets, configurable `identities`/`servers`/`policyRules`, no placeholder secrets).

## [1.0.0] - Production v1.0.0 Hardening & Verifiability
- **Licensing & Packaging:** Added Apache-2.0 `LICENSE`, synced package version (`1.0.0` in `pyproject.toml` and `mcpgw.__version__`), added `SECURITY.md`, `CONTRIBUTING.md`, `.github/workflows/release.yml` (PyPI OIDC), and Kubernetes Helm chart (`deploy/helm/mcpgw/`).
- **Native MCP `2026-07-28` Stateless HTTP:** Added `listen.stateless_http` / `listen.json_response` configuration and `InMemorySubscriptionBus` + `ListenHandler` (`subscriptions/listen` with `ToolsListChanged`) alongside existing handshake-era support.
- **Security Controls:**
  - SSRF, DNS-rebinding, and TLS leaf/SPKI SHA-256 pinning (`mcpgw.edge.network` + `HttpUpstream`, `follow_redirects=False`).
  - Guarded upstream `sampling/createMessage` and `elicitation/create` rejection + explicit `resources/read` and `prompts/get` denial logging.
  - Auto-sink fallback tagging (`defaults.auto_tag_sinks: true` + `infer_sink_tags`) and `mcpgw doctor` posture audit.
  - Run-token `jti` revocation (`MemoryJtiRevocationStore`, `POST /control/run-tokens/revoke`) and API-key rotation (`secondary_key_hashes`, `mcpgw keys rotate-apikey`), expiry (`expires_at`), and revocation (`mcpgw keys revoke-apikey`).
  - Rolling per-run egress fragment buffer (`check_fragmented_flow` across SQLite/Postgres/Redis, mitigating `KB-02` by default) and optional off-by-default async semantic/LLM judge tier (`mcpgw.inspect.semantic`, addressing `KB-01`).
  - External checkpoint anchoring (`FileAppendAnchor`, `WebhookAnchor`, `S3ObjectLockAnchor`, and `mcpgw evidence verify --anchor ...`) defeating post-checkpoint DB tail truncation.
- **Policy Tooling, RBAC, UI, & SIEM Export:** Added `identity` and `role` RBAC matching, `mcpgw policy lint|test|audit-report|simulate`, zero-restart hot reload (mtime watch, `SIGHUP`, `POST /admin/api/policy/reload`), live Admin UI approvals (`POST /admin/api/approvals/{id}/{approve|deny}`), OTLP/JSON SIEM export (`mcpgw evidence export --format otlp`), `mcpgw evidence prune`, and `docs/POLICY_COOKBOOK.md`.
- **Expanded Benchmarks & Demo:** Expanded MCPSecBench adapter to 34 scenarios (45 total attacks, 60 benign calls) with no-gateway baseline ASR and 95% Wilson CIs (`bench/results/phase-7.{json,md}`), added 50–500 concurrent client load & memory benchmark (`bench/load.py` -> `bench/results/load.{json,md}`), and added runnable `scripts/demo_trifecta.py` (`docs/DEMO.md`).

## [0.8.0] - Phase 8 (Team mode and hardening)
- Implemented OAuth 2.1 resource-server JWT validation (`mcpgw.identity.oauth.OAuthVerifier`) with strict `alg` allowlist (rejecting `none`/symmetric confusion), required claim checks (`sub`, `exp`, `aud`, `iss`), static/remote JWKS caching, and zero-passthrough client token termination at `_BearerAuthMiddleware`.
- Implemented gateway-issued HMAC-SHA256 run tokens (`mcpgw.identity.tokens`: `issue_run_token`, `verify_run_token`, `POST /control/run-tokens`, `X-MCPGW-Run-Token` / `_meta["mcpgw/run_token"]`) establishing **`strong`** run binding with clean fallback on tampered/expired/foreign tokens.
- Implemented AES-256-GCM envelope-encrypted credential broker (`mcpgw.creds`: `EnvAesGcmKms`, `KmsProvider`, `CredentialStore`), outbound attachment on `HttpUpstream`, secret stripping on `StdioUpstream`, `mcpgw creds set|list|rotate-kek` CLI commands, and hot rotation without restarts.
- Implemented multi-replica HA storage (`mcpgw.storage`: `SqlAlchemyEvidenceStore` with PostgreSQL `pg_advisory_xact_lock(70671001)` serialized global hash chain, `SqlAlchemyPinStore`, `SqlAlchemyApprovalStore`, `SqlAlchemyRunStore`, plus `RedisRunStore`, `RedisCounterStore`, and `InMemoryRedis`).
- Implemented read-only Admin REST API & hardened dashboard (`mcpgw.admin`: `/healthz`, `/admin/`, `/admin/api/{overview,decisions,pins,approvals,health}`) with strict CSP nonces, `X-Frame-Options: DENY`, and zero `innerHTML`.
- Added `mcpgw import claude-desktop` CLI & importer (`mcpgw.cli.importer`) with backup creation and generated valid YAML configs, non-root `Dockerfile`, `docker-compose.yml` (`postgres` + `redis` + `gateway`), `.dockerignore`, `docs/QUICKSTART.md`, and `docs/THREAT_MODEL.md`.

## [0.7.0] - Phase 7 (Benchmark & verification harness)
- Implemented declarative Phase 7 benchmark suite in `bench/` (`schema.py`, `runner.py`, `metrics.py`, `recorder.py`, `report.py`, `phase7.py`) running every scenario across `off`, `audit`, and `enforce` modes with mandatory baseline `off`-mode validity enforcement and stub-gateway self-tests (`PassThroughStubTarget`, `DenyAllStubTarget`).
- Added 11 built-in YAML attack scenarios (`s01_trifecta` through `s11_approval_bypass_probe`), secret-scrubbed benign trace recorder/replayer with 25-call `default_benign.yaml` replay suite, and optional seeded `--llm-agent` driver hook.
- Evaluated public benchmarks (`MCPSecBench` MIT vs `MCP-SafetyBench` un-licensed live-SaaS), documented decisions in `DECISIONS.md`, and implemented `bench/adapters/mcpsecbench.py` and `bench/adapters/mcpsafetybench.py`.
- Added `mcpgw bench run --all|--fast`, `mcpgw bench record`, and `mcpgw bench replay` CLI subcommands, CI fast/nightly benchmark triggers in `.github/workflows/ci.yml`, `make bench-p7`, and generated `bench/results/phase-7.json` & `bench/results/phase-7.md`.

## [0.6.0] - Phase 6 (Signed evidence, verification, and observability)
- Implemented Ed25519 key management (`mcpgw.evidence.keys`: `generate_ed25519_keypair` with `0o600` private PEM and optional passphrase, `SigningKey`, `load_private_key`, `load_public_keyring`) and `mcpgw keys init` CLI.
- Upgraded `EvidenceStore` with `checkpoints` table signing (`checkpoint_every_n`, `checkpoint_interval_s`, and shutdown checkpointing), idempotent `schema_version` / `PRAGMA user_version` upgrades, keyring verification reporting `last_verified_checkpoint`, and canonical JSONL export (`mcpgw evidence verify --pubkey FILE`, `mcpgw evidence export`).
- Implemented `mcpgw.obs` (`TelemetryManager` for OpenTelemetry spans `mcpgw.tools.call`/`mcpgw.policy`/`mcpgw.inspect`/`mcpgw.upstream` and gateway/upstream latency, decision, inspector, approval-wait, and error metrics; batched async OTLP `LangfuseExporter` posting to `/api/public/otel/v1/traces` correlated by `run_id` with `LANGFUSE_BASE_URL` `.env` support; `sanitize` scrubber for secrets, raw args, and canary tokens).
- Added Phase 6 unit tests (roundtrip, full tamper matrix, key rotation, v0->v1 migration, OTel + Langfuse mock exporter, telemetry hygiene scan), `kill -9` crash-safety integration test + end-to-end Langfuse HTTP test, and `bench/phase6.py` (`bench/results/phase-6.json`).

## [0.5.0] - Phase 5 (Approvals, budgets, and resilience)
- Implemented `mcpgw.approvals` (SQLite WAL `ApprovalStore` supporting single-use `call`, `run`, and `window` scopes, prior denial persistence, expiry, `redact_args_preview` scrubber, and async Slack-compatible `WebhookNotifier` with bounded retries).
- Added `mcpgw approvals list`, `mcpgw approvals approve ID --scope call|run|window`, and `mcpgw approvals deny ID` CLI commands with `admin` evidence logging.
- Extended `mcpgw.policy` (`mypy` strict) with `calls_per_run`, `calls_per_tool`, and repeated-call `loop_threshold`/`loop_window_s` limits (`deny.budget`, `deny.loop`) alongside native `verdict="ask"` handling.
- Implemented per-upstream `CircuitBreaker` (`closed`/`open`/`half_open` single-probe), bounded retries restricted to `idempotent`-tagged tools, active `UpstreamRegistry.poll_health()` removal/restoration on recovery, and configurable fail-closed / fail-open handling (`policy`, `RunStore`, `EvidenceStore` bounded queue).
- Added Phase 5 unit, fault-injection, webhook, circuit-breaker, 200-concurrent-call chaos, and overhead benchmark tests (`bench/phase5.py` -> `bench/results/phase-5.json`).

## [0.4.0] - Phase 4 (Run context, provenance, and argument/result inspectors)
- Implemented `mcpgw.provenance` (`mypy` strict): pure text normalization (NFKC, zero-width strip, lowercase, whitespace collapse), bounded percent/base64 decoding, hashed 12-char shingles + high-entropy tokens, `check_flow`, and SQLite WAL `RunStore` (`runs`, cascading `run_labels`, TTL expiration, and 50,000-fingerprint/run cap).
- Added client-supplied `medium` binding (`X-MCPGW-Run-Id` HTTP header or `_meta["mcpgw/run_id"]`) and identity + `idle_window_s` derived `weak` binding, plus `RunsConfig`, `InspectionConfig`, and `FailureModesConfig` in `GatewayConfig`.
- Implemented pure `mcpgw.inspect.arguments` and `mcpgw.inspect.results` supporting `pass`, `redact`, `truncate`, and `quarantine_result` actions.
- Extended `mcpgw.policy` (`mypy` strict) with `resolve_result_labels` (`{server}` expansion, trust tier, and `result_severity_gte`), `evaluate_deep`, `DeepFacts`, and `when` clauses (`labels_all`, `labels_any`, `flow_match`, `argument_severity_gte`, `result_severity_gte`, `min_binding`), emitting `deny.trifecta`, `deny.direct_flow`, and `ask.flow`.
- Integrated deep-path checks, result inspection, fail-closed `RunStore` degradation, and evidence logging (`run_id`, `binding`, `labels`, `findings`) into `GatewayServer` (`0.4.0`), added `docs/KNOWN_BYPASSES.md`, scenarios `S1`–`S7`, benign workflow traces, and `bench/phase4.py` (`bench/results/phase-4.json`).

## [0.3.0] - Phase 3 (Tool pinning, quarantine, and definition inspector)
- Implemented `mcpgw.inspect` pure definition inspector (`inspect_definition`, `Finding`, `Severity`, detecting hidden tags, invisible/bidi unicode, HTML/Markdown comments, prompt injection, sensitive files, cross-tool exfiltration, base64 blobs, excessive length, and schema-embedded instructions).
- Implemented `mcpgw.pins` (`canonicalize_definition`, `hash_definition`, `diff_definitions`, and SQLite WAL `PinStore` supporting `tofu`/`hold`, quarantine on drift, `approve`/`reject`, and restart persistence).
- Extended `mcpgw.policy` with `when.definition_severity_gte` and `decision: quarantine` support, and integrated pin reconciliation + quarantine filtering + `deny.pin_mismatch` enforcement into `GatewayServer` and `UpstreamRegistry`.
- Added `mcpgw pins list|diff|approve|reject` CLI commands with `admin` evidence logging.
- Added labeled tool definition corpus (`tests/data/definitions/corpus.json`: 105 benign, 35 poisoned), Phase 3 unit/fuzz/integration/adversarial/corpus tests, and `bench/phase3.py` (`bench/results/phase-3.json`).

## [0.2.0] - Phase 2 (Identity, fast-path policy, and evidence log v0)
- Implemented `mcpgw.identity` (`RunContext`, `IdentityRecord`, `Authenticator`, `mcpgw_<id>_<secret>` key generation and constant-time SHA-256 verification).
- Implemented `mcpgw.policy` (`mypy` strict pure-function `evaluate_fast`, `bucket_take` token bucket, `consume_limits`, YAML loader with line-numbered errors, `off`/`audit`/`enforce` modes).
- Implemented `mcpgw.evidence` (SQLite WAL `synchronous=FULL` append-only hash-chained `evidence` table, canonical JSON, argument hashing, and `verify_chain`).
- Integrated `tools/list` filtering, `tools/call` policy enforcement, HTTP Bearer auth middleware, and per-call evidence logging into `GatewayServer`.
- Added CLI commands: `mcpgw keys new-apikey`, `mcpgw policy check`, `mcpgw evidence verify`, and `mcpgw evidence tail`.
- Added Phase 2 unit, Hypothesis property, integration, adversarial tamper, and performance tests (`P2-U-01`..`P2-P-01`) and `bench/results/phase-2.json`.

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
