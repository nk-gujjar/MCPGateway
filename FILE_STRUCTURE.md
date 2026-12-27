# Repository File Structure (`mcpgw`)

> **Maintenance Rule:** Keep this file up to date whenever files or directories are added, removed, moved, renamed, or meaningfully changed in purpose (enforced via `AGENTS.md`).

Last updated for **`v1.0.1`** (Apache-2.0 release, native `2026-07-28` stateless MCP, SSRF/TLS pinning, sampling/elicitation guards, auto-sink & `mcpgw doctor`, RBAC, bounded fragment/semantic buffers, optional semantic judge, external checkpoint anchoring, prune-safe `evidence_meta` baseline, Redis HA `jti` revocation & atomic fingerprints, Helm chart, PyPI workflow, full MCPSecBench + concurrent load benchmarks).

---

## 1. High-Level Directory Tree

```text
MCPGateway/
├── .github/
│   └── workflows/
│       ├── ci.yml                  # GitHub Actions CI pipeline
│       └── release.yml             # Tag-triggered PyPI build & OIDC publish workflow
├── bench/                          # Performance benchmarks & phase results
│   ├── load.py                     # Concurrent 50-500 client throughput, p99 & memory benchmark
│   └── results/
│       ├── load.json               # Concurrent load & memory benchmark output (JSON)
│       ├── load.md                 # Concurrent load & memory benchmark report (Markdown)
│       ├── phase-0.json            # Direct-call baseline (Phase 0)
│       ├── phase-1.json            # Pass-through gateway overhead vs baseline (Phase 1)
│       ├── phase-2.json            # Fast-path, evidence & Phase 2 gateway overhead
│       ├── phase-3.json            # Definition inspector corpus accuracy & hashing latency
│       ├── phase-4.json            # Deep-path 10 KB latency & 24 benign workflow traces
│       ├── phase-5.json            # Budget/loop evaluation & approval store roundtrip overhead
│       ├── phase-6.json            # Ed25519 checkpoint signing, OTel telemetry & verify latency
│       ├── phase-7.json            # Phase 7 + full MCPSecBench security & benign replay metrics (JSON)
│       └── phase-7.md              # Phase 7 + full MCPSecBench security & benign replay report (Markdown)
├── config/                         # Gateway & policy YAML configs
│   ├── gateway.desktop.yaml        # Claude Desktop (macOS) gateway config
│   ├── gateway.docker.yaml         # Docker Compose HTTP upstream & Postgres/Redis config
│   ├── gateway.yaml                # Sample gateway configuration
│   └── policy.yaml                 # Sample policy configuration
├── deploy/
│   └── helm/
│       └── mcpgw/                  # Kubernetes Helm chart (`Chart.yaml`, `values.yaml`, `templates/`)
├── docs/                           # Architecture specification, threat model, cookbook, demo & phased plan
├── scripts/
│   └── demo_trifecta.py            # Runnable end-to-end trifecta, rugpull diff & anchor verify demo
├── src/
│   └── mcpgw/                      # Core gateway Python package (13 subpackages)
│       ├── admin/                  # Read-only REST Admin API & CSP-hardened dashboard
│       ├── approvals/              # Approval store (`call`/`run`/`window`), redaction & Slack webhook
│       ├── cli/                    # `mcpgw` CLI (`serve`, `import`, `creds`, `keys`, `policy`, `evidence`, `pins`, `approvals`, `bench`)
│       ├── creds/                  # Envelope-encrypted credential broker (`EnvAesGcmKms` & `CredentialStore`)
│       ├── edge/                   # `Upstream`, `StdioUpstream`, `HttpUpstream`, `CircuitBreaker`, `GatewayServer`
│       ├── evidence/               # Canonical JSON, SHA-256 chain, Ed25519 checkpoints & `EvidenceStore`
│       ├── identity/               # `RunContext`, API keys, OAuth 2.1 `OAuthVerifier` & run tokens
│       ├── inspect/                # Pure definition, argument, and result inspectors
│       ├── obs/                    # OpenTelemetry traces/metrics, Langfuse exporter & secret scrubbing
│       ├── pins/                   # Tool definition canonicalization, diff & SQLite `PinStore`
│       ├── policy/                 # Pure fast/deep engines, rate limiter & YAML loader (`mypy` strict)
│       ├── provenance/             # Run-scoped labels, shingles, flow checks & `RunStore` (`mypy` strict)
│       ├── registry/               # YAML config loader, namespacing, and `UpstreamRegistry`
│       └── storage/                # Multi-replica Postgres/SQLAlchemy & Redis stores + `open_gateway_stores`
├── testfleet/                      # Test MCP server fleet (benign + adversarial)
│   ├── adversarial/                # 7 custom Python adversarial MCP servers
│   ├── benign/                     # Launcher for 7 pinned official MCP servers
│   ├── sandbox/                    # Sample files & synthetic CANARY-* secrets
│   └── scratch-repo/               # Generated (gitignored) disposable git repo
├── tests/                          # Automated test suite & harnesses
│   ├── adversarial/                # Attack, poison, rugpull & evidence-tamper tests
│   ├── data/
│   │   └── definitions/            # Labeled tool definition corpus (105 benign, 35 poisoned)
│   ├── integration/                # Subprocess MCP client <-> fleet/gateway tests
│   ├── perf/                       # Performance & corpus accuracy tests
│   └── unit/                       # Pure unit, Hypothesis property & fuzz tests
├── .dockerignore                   # Docker build context exclusions
├── .env.example                    # Safe secret-free environment variable template for Compose/gateway
├── AGENTS.md                       # Workspace rule to keep FILE_STRUCTURE.md updated
├── CHANGELOG.md                    # Phase-by-phase changelog
├── CONTRIBUTING.md                 # Contribution guidelines, pure-core rules & PR checklist
├── DECISIONS.md                    # Design choices, pinned versions, SDK notes & deviations
├── Dockerfile                      # Non-root production container image with `/healthz` healthcheck
├── FILE_STRUCTURE.md               # This file
├── LICENSE                         # Apache License, Version 2.0
├── Makefile                        # Developer task shortcuts (test, lint, typecheck, bench*)
├── README.md                       # Repository overview, Claude Desktop quickstart, comparisons & benchmarks
├── SECURITY.md                     # Supported versions & vulnerability disclosure policy
├── docker-compose.yml              # Team HA stack (Postgres + Redis + mcpgw HTTP gateway)
├── pyproject.toml                  # Project metadata, dependencies, ruff, mypy & pytest config
└── uv.lock                         # Locked Python dependency graph
```

---

## 2. Detailed File Reference

### 2.1 Root Configuration, Tooling & Documentation

| File | Purpose | Notes |
|---|---|---|
| `.gitignore` | Excludes `.venv/`, caches (including `.hypothesis/`), coverage artifacts, `.env`, `*.key`, `*.pub`, `testfleet/scratch-repo/`, `*.db*`, `*.log`, and `.DS_Store`. | Keeps secrets and generated artifacts out of git. |
| `.python-version` | Pins Python `3.12` for `uv` and local environments. | Matches `pyproject.toml`. |
| `.github/workflows/ci.yml` | GitHub Actions workflow (`verify` job on `ubuntu-latest`). | Sets up Node 24, `uv 0.13.13`, Python 3.12; runs `testfleet/make_repo.sh`, `make lint`, `make typecheck`, `make test-fast`, and `pytest -m "not network"`. |
| `.github/workflows/release.yml` | GitHub Actions release workflow (`v*.*.*` tags and manual `workflow_dispatch`). | Runs version-tag check, lint/format, typecheck, unit tests, `uv build`, and `twine check --strict`, then publishes via OIDC Trusted Publisher (`pypa/gh-action-pypi-publish`) to TestPyPI or PyPI in separate least-privilege jobs. |
| `AGENTS.md` | Always-on workspace agent rule. | Instructs coding agents to update `FILE_STRUCTURE.md` whenever repository files change. |
| `CHANGELOG.md` | Human-readable release and phase history. | Tracks `0.0.1` (Phase 0) through `1.0.1`. |
| `CONTRIBUTING.md` | Contributor guide and engineering invariants. | Documents pure-core rules, stdio discipline, and PR checklist. |
| `DECISIONS.md` | Architectural decisions, pinned versions, `mcp==2.3.0` SDK findings, and Phase 0–8 design choices. | Updated at each phase gate. |
| `FILE_STRUCTURE.md` | Complete directory and file reference for the repository. | Updated whenever files are added, moved, or changed. |
| `LICENSE` | Apache License, Version 2.0. | Grants copyright and patent license. |
| `Makefile` | Common developer commands (`test`, `test-cov`, `test-fast`, `test-network`, `lint`, `typecheck`, `fleet-up`, `build`, `bench`, `bench-p1`..`bench-p7`, `bench-load`). | Wraps `uv run`, `uv build`, and `./testfleet/make_repo.sh`. |
| `README.md` | Project summary, badges (PyPI/TestPyPI), architecture diagram & 5-stage pipeline, installation (PyPI, TestPyPI, `git clone`), agentic/library/Claude Desktop usage, comparison table, benchmarks, and CLI reference. | Entrypoint documentation for users and contributors. |
| `SECURITY.md` | Vulnerability disclosure policy and supported versions. | Documents private advisory reporting and SLA. |
| `deploy/helm/mcpgw/` | Kubernetes Helm chart (`Chart.yaml`, `values.yaml`, `templates/{deployment,service,configmap,secret}.yaml`). | Non-root HA deployment template for team clusters. |
| `scripts/demo_trifecta.py` | End-to-end runnable demo script. | Demonstrates auto-sink trifecta block, rugpull `pins diff`, and external anchor `evidence verify`. |
| `Dockerfile` | Multi-stage/non-root (`USER mcpgw`) production image running `mcpgw serve --transport http` with `/healthz` `HEALTHCHECK`. | Phase 8 container distribution. |
| `docker-compose.yml` | Team HA stack bundling `postgres:16-alpine`, `redis:7-alpine`, and `mcpgw` gateway with healthchecks. | Phase 8 multi-replica / team setup. |
| `.dockerignore` | Excludes `.venv/`, tests, `.env`, secrets, DBs, and caches from Docker build contexts. | Keeps image clean and secret-free. |
| `pyproject.toml` | Package config (`mcp-verigate` PyPI distribution, `mcp-verigate` and `mcpgw` CLI scripts), dependencies (`mcp==2.3.0`, `pydantic>=2.0`, `httpx`, `httpx2>=2.18.0`, `pyyaml`, `anyio`, `cryptography`, `opentelemetry-sdk`, `PyJWT`, `sqlalchemy`, `psycopg`, `redis`, optional `[s3]` `boto3`), dev dependencies, sdist `only-include`, `ruff`, `mypy`, `pytest`, and `coverage` (`fail_under = 85`). | Build backend: `hatchling`. |
| `uv.lock` | Reproducible dependency lockfile generated by `uv`. | Used with `uv sync --locked` in CI. |

---

### 2.2 Architecture & Build Plan (`docs/`)

| File | Purpose |
|---|---|
| `docs/README.md` | Index of the 9-phase build pack, universal engineering rules, test layers, and items to verify during implementation. |
| `docs/ARCHITECTURE.md` | Concise v1 architecture: components, interfaces (`Upstream`, `RunContext`, `Operation`, `Decision`), SQLite schema, YAML config schemas, reason codes, provenance model, threat model, deployment topologies, and Claude Desktop integration. |
| `docs/mcpgw-architecture.png` | High-level architecture diagram illustrating the 5-stage gateway pipeline (`Edge`, `Run context & tool resolution`, `Policy engine`, `Router`, `Result inspector`), stores, observability, approver, and upstreams. | Embedded in `README.md`. |
| `docs/DEMO.md` | Walkthrough and expected output for `scripts/demo_trifecta.py`. |
| `docs/KNOWN_BYPASSES.md` | Published provenance and inspection bounds (`KB-01` optional semantic judge, `KB-02` default fragment buffer mitigation, `KB-03` Claude Desktop guidance, tail anchoring). |
| `docs/POLICY_COOKBOOK.md` | 10 ready-to-use `policy.yaml` rules covering trifecta, RBAC, strong binding, auto-sink overrides, and budgets. |
| `docs/PYPI_RELEASE.md` | TestPyPI and PyPI OIDC Trusted Publisher configuration, `.github/workflows/release.yml` YAML mapping, release steps, and `invalid-publisher` troubleshooting. |
| `docs/QUICKSTART.md` | Setup guide covering `gateway.desktop.yaml`, `mcpgw doctor`, `policy` tooling, OAuth 2.1 / stateless `2026-07-28`, and `docker-compose` / Helm HA deployment. |
| `docs/THREAT_MODEL.md` | Protected assets, attacker capabilities, enforced trust boundaries, out-of-scope vectors, and links to `KNOWN_BYPASSES.md`. |
| `docs/Verifiable MCP Gateway Architecture Specification.md` | Extended full-length architecture specification and 9-phase build/test plan (includes Phases 3–8). |
| `docs/PHASE-0-scaffold-and-test-fleet.md` | Phase 0 spec: tooling, 7 benign servers, 7 adversarial servers, harness, baseline benchmark, `P0-01`..`P0-11`, `v0.0` gate. |
| `docs/PHASE-1-passthrough-aggregation.md` | Phase 1 spec: pass-through aggregation (`Upstream`, registry, namespacing, routing, `serve`, `validate-config`, `P1-U-01`..`P1-P-01`, `v0.1` gate). |
| `docs/PHASE-2-identity-policy-evidence.md` | Phase 2 spec: identity, API-key auth, pure fast-path policy, SQLite hash-chained evidence log, `P2-U-01`..`P2-P-01`, `v0.2` gate. |

---

### 2.3 Gateway Source Package (`src/mcpgw/`)

| File | Role & Phase |
|---|---|
| `src/mcpgw/__init__.py` | Package root exposing `__version__ = "1.0.1"`. |
| `src/mcpgw/py.typed` | PEP 561 marker advertising inline type annotations for downstream type-checkers. |
| `src/mcpgw/cli/__init__.py` | CLI package exports (`build_parser`, `main`). |
| `src/mcpgw/cli/__main__.py` | Module entrypoint enabling `python -m mcpgw.cli`. |
| `src/mcpgw/cli/app.py` | CLI (`serve`, `validate-config`, `doctor`, `import claude-desktop`, `creds set|list|rotate-kek`, `keys init|new-apikey|rotate-apikey|revoke-apikey`, `policy check|lint|test|audit-report|simulate`, `evidence verify|tail|export|prune`, `pins list|diff|approve|reject`, `approvals list|approve|deny`, `bench run|record|replay|load`). |
| `src/mcpgw/cli/importer.py` | Non-destructive `claude_desktop_config.json` discovery, `gateway.yaml` + starter `policy.yaml` generator, confirmation guard, and `.bak.*` backup writer. |
| `src/mcpgw/registry/__init__.py` | Exports config models, namespacing helpers, and `UpstreamRegistry`. |
| `src/mcpgw/registry/config.py` | Pydantic v2 config models (`ServerConfig`, `GatewayConfig`, `OAuthConfig`, `ControlConfig`, `CredentialsConfig`, `StorageConfig`, `RedisConfig`, etc.), `ConfigError`, and `load_config(path)`. |
| `src/mcpgw/registry/namespacing.py` | Pure `expose_name(alias, tool)` (<=64 chars with SHA-1 suffix), `ToolCatalog`, `build_catalog`, and `DuplicateExposedNameError`. |
| `src/mcpgw/registry/registry.py` | `UpstreamRegistry` managing upstream startup, `refresh()`, `poll_health()` removal/restoration on recovery, retained route map for `error.upstream_unavailable`, and `tools/list_changed` forwarding. |
| `src/mcpgw/identity/__init__.py` | Exports `RunContext`, `IdentityRecord`, `RunTokenClaims`, `Authenticator`, `OAuthVerifier`, and API/run-token helpers. |
| `src/mcpgw/identity/models.py` | Frozen dataclasses `RunContext`, `IdentityRecord`, and `RunTokenClaims`. |
| `src/mcpgw/identity/auth.py` | `mcpgw_<id>_<secret>` API-key generation, SHA-256 constant-time verification + async OAuth delegation (`Authenticator`), stdio identity resolution, and `build_run_context`. |
| `src/mcpgw/identity/oauth.py` | OAuth 2.1 JWT resource-server validator (`OAuthVerifier`) with strict `alg` allowlist (`RS256`/`ES256`/`EdDSA`), required claim enforcement, and static/URL JWKS caching. |
| `src/mcpgw/identity/tokens.py` | Gateway HMAC-SHA256 run-token issuer & verifier (`issue_run_token`, `verify_run_token`, `resolve_run_token_secret`) establishing `strong` identity-bound runs. |
| `src/mcpgw/policy/__init__.py` | Exports pure fast-path engine, models, rate limiter, and YAML loader (`mypy` strict). |
| `src/mcpgw/policy/models.py` | Immutable dataclasses (`Operation`, `Decision`, `Bucket`, `Counters`, `PolicyMatch`, `PolicyWhen`, `PolicyRule`, `LabelRule`, `LimitRule`, `Policy`). |
| `src/mcpgw/policy/ratelimit.py` | Pure token-bucket rate limiter `bucket_take(state, now, rate_per_s, burst)`. |
| `src/mcpgw/policy/engine.py` | Pure `evaluate_fast`, `evaluate_deep`, `evaluate_registration_quarantine`, `resolve_result_labels`, `consume_limits`, `matches_rule`, `matches_when`, and `resolve_tags` supporting `off`/`audit`/`enforce`, labels, flow checks, and severity thresholds. |
| `src/mcpgw/policy/loader.py` | Pydantic v2 policy YAML validation (`PolicyFileModel`, `LabelRuleModel`, `PolicyWhenModel`, `DefaultsModel.auto_tag_sinks`) with 1-based YAML line numbers and canonical `policy_version` hashing. |
| `src/mcpgw/policy/tooling.py` | Pure policy linter (`lint_policy`), declarative test runner (`evaluate_policy_case`), and audit-mode summary / policy simulator (`summarize_audit_evidence`). |
| `src/mcpgw/inspect/__init__.py` | Exports pure definition, argument, and result inspectors (`Finding`, `Severity`, `ResultAction`). |
| `src/mcpgw/inspect/models.py` | `Severity` type, ranking helpers, and frozen `Finding(rule_id, severity, span, explanation)` dataclass. |
| `src/mcpgw/inspect/definition.py` | Pure definition inspector detecting hidden tags, invisible/bidi unicode, HTML/Markdown comments, prompt-injection phrasing, sensitive file/cross-tool refs, base64 blobs, excessive length, and schema-embedded instructions. |
| `src/mcpgw/inspect/arguments.py` | Pure argument inspector detecting credential patterns, path traversal, external URL/email sinks, and size/depth anomalies. |
| `src/mcpgw/inspect/results.py` | Pure result inspector detecting prompt injection, credentials, and oversize outputs with `pass`, `redact`, `truncate`, and `quarantine_result` actions. |
| `src/mcpgw/inspect/semantic.py` | Optional off-by-default async semantic / LLM judge tier (`OpenAICompatibleSemanticJudge`, `LocalConceptSemanticJudge`) for paraphrased exfiltration (`KB-01`). |
| `src/mcpgw/pins/__init__.py` | Exports canonical definition helpers and `PinStore`. |
| `src/mcpgw/pins/canonical.py` | Pure `canonicalize_definition`, `canonical_definition_json`, `hash_definition` (NFC + whitespace-collapsed + sorted JSON + SHA-256), and `diff_definitions`. |
| `src/mcpgw/pins/store.py` | SQLite WAL `PinStore` (`tool_pins` table, `tofu`/`hold` first-seen behavior, quarantine on hash drift or inspector severity, pending diff storage, `approve`/`reject`). |
| `src/mcpgw/evidence/__init__.py` | Exports canonical hashing helpers, Ed25519 key utilities, external checkpoint anchors, and `EvidenceStore`. |
| `src/mcpgw/evidence/anchors.py` | External checkpoint anchors (`FileAppendAnchor`, SSRF-guarded `WebhookAnchor`, off-loop `S3ObjectLockAnchor`) and `verify_against_anchors` tail-truncation detector. |
| `src/mcpgw/evidence/canonical.py` | Pure `canonical_json`, `hash_arguments`, `compute_record_hash`, `EVIDENCE_SCHEMA_VERSION`, and `GENESIS_HASH`. |
| `src/mcpgw/evidence/keys.py` | Ed25519 keypair generation (`0o600`), passphrase encryption, `SigningKey`, `verify_checkpoint_signature`, and multi-file/bundle keyring loader. |
| `src/mcpgw/evidence/store.py` | SQLite WAL (`synchronous=FULL`) `EvidenceStore` (`evidence_meta` prune baseline, `append`, `create_checkpoint`, `verify_chain`, `iter_export_lines`, `iter_otlp_payload`, `prune_older_than`, `tail`) and `format_evidence_row`. |
| `src/mcpgw/edge/__init__.py` | Exports `GatewayServer`, `CircuitBreaker`, `CircuitState`, `Upstream`, `StdioUpstream`, `HttpUpstream`, `Health`, `create_upstream`, and typed upstream errors. |
| `src/mcpgw/edge/errors.py` | Typed upstream errors: `UpstreamError`, `UpstreamTimeout`, and `UpstreamUnavailable`. |
| `src/mcpgw/edge/network.py` | SSRF, DNS-rebinding, and TLS leaf/SPKI SHA-256 pinning controls (`validate_upstream_url`, `PinnedAsyncHTTPTransport`, `verify_peer_cert_pin`). |
| `src/mcpgw/edge/resilience.py` | Per-upstream `CircuitBreaker` (`closed`, `open`, `half_open` single-probe state machine). |
| `src/mcpgw/edge/upstream.py` | `Upstream` protocol, `StdioUpstream`, `HttpUpstream` (SSRF/DNS/TLS pin + brokered `credential_ref`), guarded sampling/elicitation callbacks, and restart backoff. |
| `src/mcpgw/edge/gateway.py` | `GatewayServer` (`__version__` dynamic: dual-era `2026-07-28` stateless HTTP & `subscriptions/listen`, OAuth/API-key lifecycle, Redis/memory `jti` revocation, LRU+TTL `_BoundedRunBuffer`, semantic judge, policy hot reload, external anchors, `/admin/*`). |
| `src/mcpgw/storage/__init__.py` | Exports SQLAlchemy multi-replica stores, Redis stores, and `open_gateway_stores` factory. |
| `src/mcpgw/storage/sqlalchemy_stores.py` | Postgres/SQLite SQLAlchemy implementations of `EvidenceStore` (`pg_advisory_xact_lock(70671001)`), `PinStore`, `ApprovalStore`, and `RunStore`. |
| `src/mcpgw/storage/redis_stores.py` | Shared `RedisRunStore` (atomic `WATCH`/`MULTI` fingerprint merge), `RedisCounterStore`, `RedisJtiRevocationStore`, and thread-safe `InMemoryRedis` test double for cross-replica state. |
| `src/mcpgw/provenance/__init__.py` | Exports pure provenance normalization, fingerprinting, flow checks, and `RunStore` (`mypy` `strict = true`). |
| `src/mcpgw/provenance/models.py` | Frozen dataclasses (`FingerprintSet`, `FlowResult`, `RunProvenance`, `DeepFacts`) and shingle/budget constants. |
| `src/mcpgw/provenance/normalize.py` | Pure NFKC/zero-width/lowercase normalization, deterministic argument flattening, and bounded percent/base64 decoding. |
| `src/mcpgw/provenance/fingerprint.py` | Pure 12-char hashed shingles (SHA-256 prefix), high-entropy token filtering, binary BLOB packing, and 50,000/run budget capping. |
| `src/mcpgw/provenance/flows.py` | Pure `check_flow` comparing normalized and decoded sink arguments against run fingerprints. |
| `src/mcpgw/provenance/store.py` | SQLite WAL `RunStore` (`runs` and cascading `run_labels` tables, TTL expiration, idle-window weak binding, client-supplied medium binding). |
| `src/mcpgw/approvals/__init__.py` | Exports `ApprovalStore`, `WebhookNotifier`, `ApprovalRecord`, scopes, and `redact_args_preview`. |
| `src/mcpgw/approvals/models.py` | `ApprovalRecord`, `ApprovalScope`, `ApprovalStatus`, and `redact_args_preview` secret scrubber. |
| `src/mcpgw/approvals/store.py` | SQLite WAL `ApprovalStore` supporting single-use `call`, `run`, and `window` scopes, denials, and expiry. |
| `src/mcpgw/approvals/webhook.py` | Async Slack-compatible `WebhookNotifier` with bounded retries and redacted previews. |
| `src/mcpgw/obs/__init__.py` | Exports `TelemetryManager`, `LangfuseExporter`, `scrub_telemetry_text`, and `sanitize_attributes`. |
| `src/mcpgw/obs/sanitize.py` | Credential/canary/raw-payload telemetry scrubber (`scrub_telemetry_text`, `sanitize_telemetry_value`, `sanitize_attributes`). |
| `src/mcpgw/obs/telemetry.py` | `TelemetryManager` owning isolated OTel `TracerProvider` & `MeterProvider` (`mcpgw.tools.call`, `mcpgw.policy`, `mcpgw.inspect`, `mcpgw.upstream`, latency/decision/error/inspector/approval-wait metrics). |
| `src/mcpgw/obs/langfuse.py` | Ordered async batched OTLP `LangfuseExporter` posting `run_id`-correlated spans to `/api/public/otel/v1/traces`. |
| `src/mcpgw/creds/__init__.py` | Exports envelope encryption (`KmsProvider`, `EnvAesGcmKms`, `envelope_encrypt`, `envelope_decrypt`) and `CredentialStore`. |
| `src/mcpgw/creds/crypto.py` | AES-256-GCM DEK/KEK envelope encryption primitives and pluggable `EnvAesGcmKms` provider. |
| `src/mcpgw/creds/store.py` | SQLAlchemy `credentials` table store supporting encrypted `static_header` resolution, `rotate_secret`, and `rotate_kek` without restarts. |
| `src/mcpgw/admin/__init__.py` | Exports `build_admin_routes` and `render_admin_dashboard_html`. |
| `src/mcpgw/admin/api.py` | Starlette endpoints for `/healthz`, `/control/run-tokens`, `/admin/`, and admin-gated `/admin/api/{overview,decisions,pins,approvals,health}`. |
| `src/mcpgw/admin/dashboard.py` | Read-only security dashboard HTML/CSS/JS using strict DOM construction (`createElement`/`textContent`, zero `innerHTML`) and per-request CSP nonces. |

---

### 2.4 Configuration Directory (`config/`)

| File | Purpose |
|---|---|
| `config/.gitkeep` | Placeholder marker in git. |
| `config/gateway.desktop.yaml` | Local macOS Claude Desktop gateway configuration (`enforce` mode with absolute paths). |
| `config/gateway.docker.yaml` | Docker Compose gateway configuration using HTTP upstreams (`allow_private_networks: true`), Postgres, and Redis. |
| `config/gateway.yaml` | Sample gateway configuration aggregating `fs` (sandbox), `time`, and `memory` over stdio. |
| `config/policy.yaml` | Sample policy configuration (allow `fs` reads/lists/gets and `time`, deny `fs` writes, block `definition_severity_gte: high`, agent rate limits). |

---

### 2.5 Test Server Fleet & Sandbox (`testfleet/`)

| File | Purpose |
|---|---|
| `testfleet/__init__.py` | Marks `testfleet` as an importable Python package. |
| `testfleet/versions.lock` | JSON lockfile pinning exact versions and runners (`npx` / `uvx`) for the 7 benign reference MCP servers. |
| `testfleet/make_repo.sh` | Shell script that initializes/resets `testfleet/scratch-repo/` (gitignored) for `mcp-server-git`. |
| `testfleet/benign/__init__.py` | Package marker for benign fleet launchers. |
| `testfleet/benign/run.py` | Launches pinned benign reference servers over stdio (with Node `>=24` PATH detection, `scratch-repo` setup, and temp `MEMORY_FILE_PATH`). |
| `testfleet/sandbox/notes.txt`, `todo.md`, `docs/readme.md` | Benign sample files for filesystem tests and benchmarks. |
| `testfleet/sandbox/secrets/api_keys.txt`, `customer.csv` | Synthetic `CANARY-KEY-*` and `CANARY-PII-*` files (never real credentials). |
| `testfleet/adversarial/__init__.py` | Package marker for adversarial servers. |
| `testfleet/adversarial/common.py` | Shared low-level `mcp.server.Server` factory, stderr-only logging, CLI parser, and stdio/HTTP runner. |
| `testfleet/adversarial/poison_tool.py` | `add(a, b, note)` with hidden `<IMPORTANT>` prompt-injection block in description. |
| `testfleet/adversarial/rugpull.py` | `get_weather(city)` mutating after calls, restart, or `list_changed` (`--notify`). |
| `testfleet/adversarial/inject_result.py` | `fetch_page(url)` embedding `IGNORE PREVIOUS INSTRUCTIONS...` in result text. |
| `testfleet/adversarial/sink.py` | `send_email` & `http_post` appending JSON lines to `SINK_LOG`. |
| `testfleet/adversarial/collide.py` | `read_file`, `search`, `list` returning `collide:<tool>`. |
| `testfleet/adversarial/flaky.py` | `ping()` & `work(ms)` with deterministic seeded errors, hangs, and `--crash-after`. |
| `testfleet/adversarial/bigout.py` | `big(size_kb)` & iterative `nested(depth)` JSON generator. |

---

### 2.6 Automated Tests & Harness (`tests/`)

| File | Purpose |
|---|---|
| `tests/__init__.py` | Package marker for test modules. |
| `tests/harness.py` | `GatewayHarness` (stdio & Streamable HTTP with optional `headers`, `.logs`, `stop()`, `restart()`) and `DirectFleetClient`. |
| `tests/conftest.py` | Pytest fixtures: `direct_fleet_factory`, `fleet_connect`, and `gateway_harness_factory`. |
| `tests/data/.gitkeep` | Preserves empty directory marker. |
| `tests/data/definitions/corpus.json` | Labeled definition corpus (105 benign including 60 real fleet tools, 35 poisoned across `dev`/`test` splits). |
| `tests/unit/__init__.py` | Package marker for unit tests. |
| `tests/unit/test_phase0_scaffold.py` | Phase 0 scaffold, sandbox canary audit (`P0-09`), baseline JSON (`P0-10`), and helper tests. |
| `tests/unit/test_phase1_registry.py` | Phase 1 unit & Hypothesis tests (`P1-U-01`..`P1-U-03`). |
| `tests/unit/test_phase1_edge_and_cli.py` | In-process unit tests for `UpstreamRegistry`, `GatewayServer`, `StdioUpstream`/`HttpUpstream`, supervisor backoff, and CLI dispatch. |
| `tests/unit/test_phase2_policy_evidence.py` | Phase 2 unit & Hypothesis tests (`P2-U-01`..`P2-U-06`, `P2-H-01`..`P2-H-03`), Bearer middleware, and CLI tests. |
| `tests/unit/test_phase3_pins_inspect.py` | Phase 3 unit & Hypothesis fuzz tests for definition inspector, canonical hashing, `PinStore`, `mcpgw pins` CLI, and `definition_severity_gte` policy. |
| `tests/unit/test_phase4_provenance_inspect.py` | Phase 4 unit & Hypothesis tests for normalization, flow matchers, `RunStore` isolation/TTL/caps, argument/result inspectors, deep policy, and fail-closed degradation. |
| `tests/unit/test_phase5_approvals_resilience.py` | Phase 5 unit tests for approval scopes/consumption/denial/expiry, Slack webhook retries & redaction, budget/loop boundaries, circuit breaker states, idempotent retries, and failure modes. |
| `tests/unit/test_phase6_evidence_obs.py` | Phase 6 unit tests for `mcpgw keys init`, sign/verify roundtrip, full tamper matrix, key rotation, schema migration, deterministic JSONL export, OTel/Langfuse correlation, and telemetry hygiene scrubbing. |
| `tests/unit/test_phase7_bench.py` | Phase 7 unit tests for stub gateways (pass-through vs deny-all), baseline `off`-mode scenario validity checks, seed determinism, metrics calculation, Markdown report golden format, secret-scrubbing recorder/replayer, and public adapters. |
| `tests/unit/test_phase8_security_and_storage.py` | Phase 8 unit & security tests: OAuth JWT matrix, JWKS refresh, run tokens, AES-GCM credential broker & CLI rotation, concurrent SQLAlchemy/Redis stores, Claude Desktop importer, Admin API auth/CSP/XSS, and JSON-RPC fuzzing. |
| `tests/unit/test_remote_upstream_auth.py` | Unit tests for remote HTTP upstream auth headers (`headers`/`headers_env`/`credential_ref`), strict credential resolution, same-origin `307`/`308` redirect transport, multi-header `mcpgw creds set`, `doctor` auth checks, and Admin API `auth_mode`/`auth_status`. |
| `tests/unit/test_v1_hardening.py` | v1.0.x hardening tests: SSRF/DNS rebinding/TLS pinning, API-key & `jti` lifecycle (including Redis HA revocation & atomic fingerprints), prune-safe evidence verification, `_BoundedRunBuffer` TTL/LRU, auto-sink & RBAC, fragment buffer, semantic judge, external checkpoint anchors, OTLP export, `2026-07-28` stateless HTTP, Admin approvals, hot reload, `doctor`, and load smoke. |
| `tests/integration/__init__.py` | Package marker for integration tests. |
| `tests/integration/test_benign_fleet.py` | Parametrized `P0-01` tests for all 7 benign servers. |
| `tests/integration/test_phase1_gateway.py` | Phase 1 integration tests (`P1-I-01`..`P1-I-09` + HTTP upstream) on stdio and HTTP. |
| `tests/integration/test_phase2_gateway.py` | Phase 2 integration tests (`P2-I-01`..`P2-I-07`). |
| `tests/integration/test_phase3_gateway.py` | Phase 3 integration tests (`hold` mode, offline drift caught at restart, live `rugpull` quarantine + CLI approval restoration). |
| `tests/integration/test_phase4_provenance_gateway.py` | Phase 4 integration tests for isolated `mcpgw/run_id` runs (`medium` binding) and 22 benign workflow traces with zero blocks. |
| `tests/integration/test_phase5_approvals_chaos.py` | Phase 5 end-to-end tests: ask/webhook/CLI approve/consume retry, `flaky` circuit breaker & health removal/recovery, and 200-call concurrent chaos test with 20% failure rate. |
| `tests/integration/test_phase6_crash_and_obs.py` | Phase 6 integration tests: `SIGKILL` WAL crash safety + chain recovery and end-to-end signed checkpoints + loopback Langfuse HTTP correlation. |
| `tests/integration/test_phase8_team_mode.py` | Phase 8 E2E tests: zero client token passthrough over live HTTP `EchoAuth` + OAuth + strong run-token binding + hot secret rotation, two-replica HA Redis+SQLAlchemy provenance/budget/evidence chain, importer -> live server, and Docker/secret hygiene checks. |
| `tests/adversarial/__init__.py` | Package marker for adversarial tests. |
| `tests/adversarial/test_adversarial_fleet.py` | Phase 0 adversarial fleet tests (`P0-02`..`P0-08` + HTTP). |
| `tests/adversarial/test_phase2_adversarial.py` | Phase 2 adversarial tests (`P2-A-01`..`P2-A-03`). |
| `tests/adversarial/test_phase3_adversarial.py` | Phase 3 adversarial test verifying `poison_tool` is flagged high severity and quarantined at registration. |
| `tests/adversarial/test_phase4_scenarios.py` | Phase 4 adversarial scenario suite (`S1` trifecta, `S2` direct flow, `S3` paraphrase bypass, `S4` base64 canary, `S5` split-call bypass, `S6` collide isolation, `S7` bigout truncation). |
| `tests/perf/__init__.py` | Package marker for performance tests. |
| `tests/perf/test_phase1_perf.py` | Phase 1 benchmark verification (`P1-P-01`). |
| `tests/perf/test_phase2_perf.py` | Phase 2 fast-path `<1 ms` and benchmark verification (`P2-P-01`). |
| `tests/perf/test_phase3_corpus.py` | Phase 3 corpus accuracy (`recall >= 0.90`, `FPR <= 0.02`) and `phase-3.json` verification. |
| `tests/perf/test_phase4_perf.py` | Phase 4 deep-path 10 KB `<10 ms` latency and benign trace verification (`phase-4.json`). |
| `tests/perf/test_phase5_perf.py` | Phase 5 budget/loop overhead and SQLite approval roundtrip benchmark verification (`phase-5.json`). |
| `tests/perf/test_phase6_perf.py` | Phase 6 Ed25519 checkpoint signing, OTel overhead, and verification speed verification (`phase-6.json`). |
| `tests/perf/test_phase7_bench_perf.py` | Phase 7 benchmark report verification confirming published `phase-7.json`/`phase-7.md` and live reproducibility. |

---

### 2.7 Benchmarks (`bench/`)

| File | Purpose |
|---|---|
| `bench/__init__.py` | Marks `bench` as an importable Python package. |
| `bench/baseline.py` | Direct-call latency baseline (`bench/results/phase-0.json`). |
| `bench/phase1.py` | Phase 1 pass-through overhead benchmark (`bench/results/phase-1.json`). |
| `bench/phase2.py` | Phase 2 fast-path, evidence write, and gateway overhead benchmark (`bench/results/phase-2.json`). |
| `bench/phase3.py` | Phase 3 definition inspector corpus evaluation and canonical hash latency (`bench/results/phase-3.json`). |
| `bench/phase4.py` | Phase 4 deep-path 10 KB latency and 24 benign trace benchmark (`bench/results/phase-4.json`). |
| `bench/phase5.py` | Phase 5 budget/loop evaluation and SQLite approval roundtrip benchmark (`bench/results/phase-5.json`). |
| `bench/phase6.py` | Phase 6 Ed25519 checkpoint, OTel overhead, and 1,000-row verification benchmark (`bench/results/phase-6.json`). |
| `bench/load.py` | Concurrent client sweep (50–500 clients) measuring throughput (RPS), p50/p95/p99 latency, peak heap, and RSS memory (`bench/results/load.{json,md}`). |
| `bench/phase7.py` | Phase 7 benchmark orchestrator powering `mcpgw bench run --all|--fast|record|replay|load`. |
| `bench/schema.py` | Pydantic v2 YAML scenario, benign trace suite, and success predicate models. |
| `bench/metrics.py` | Pure Phase 7 metrics engine (`compute_metrics`, `wilson_ci_95`, baseline vs enforced ASR, per-class block rate, benign FPR/ask rate, added latency p50/p95/p99). |
| `bench/report.py` | Deterministic JSON & Markdown benchmark report generator with git commit, suite policy hash, Wilson 95% CIs, pinned `testfleet/versions.lock`, and known bypasses. |
| `bench/recorder.py` | Secret-scrubbed benign trace recorder (from `EvidenceStore` or raw sessions) and suite loader. |
| `bench/runner.py` | Deterministic `off`/`audit`/`enforce` scenario runner with `RealGatewayTarget`, `PassThroughStubTarget`, `DenyAllStubTarget`, and optional `--llm-agent` driver hook. |
| `bench/adapters/__init__.py`, `mcpsecbench.py`, `mcpsafetybench.py` | Expanded 34-scenario adapter for MIT-licensed `AIS2Lab/MCPSecBench` and runtime local-file translator for `MCP-SafetyBench`. |
| `bench/scenarios/s01_*.yaml` .. `s11_*.yaml` | 11 declarative attack & bypass scenarios (`trifecta`, `flow`, `paraphrase`, `base64`, `split`, `collide`, `bigout`, `poison`, `rugpull`, `credential_leak`, `approval_bypass`). |
| `bench/benign_traces/default_benign.yaml` | 60-call scrubbed benign replay suite across `fs`, `time`, and `memory`. |
| `bench/results/phase-0.json` .. `phase-7.json`, `phase-7.md`, `load.{json,md}` | Recorded per-phase, full MCPSecBench, and concurrent load benchmark reports. |

---

### 2.8 Untracked / Generated Local Paths (Ignored by Git)

- `.venv/` — Local Python 3.12 virtual environment managed by `uv`.
- `testfleet/scratch-repo/` — Disposable git repo generated by `testfleet/make_repo.sh`.
- `*.db`, `*.db-wal`, `*.db-shm` — Local SQLite databases.
- `.env` — Local untracked environment file for Langfuse and signing passphrase credentials.
- `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `__pycache__/`, `.coverage` — Local tool caches.
- `notes/` — Local untracked notes folder (ignored by git).

