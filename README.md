# mcp-verigate

[![CI](https://github.com/nk-gujjar/MCPGateway/actions/workflows/ci.yml/badge.svg)](https://github.com/nk-gujjar/MCPGateway/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/badge/PyPI-mcp--verigate-blue.svg)](https://pypi.org/project/mcp-verigate/)
[![TestPyPI](https://img.shields.io/badge/TestPyPI-mcp--verigate-orange.svg)](https://test.pypi.org/project/mcp-verigate/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](pyproject.toml)
[![MCP Spec 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28%20%7C%202025--11--25-green.svg)](docs/ARCHITECTURE.md)

A **verifiable MCP gateway**: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, deterministic policy enforcement, encrypted credential brokering, and Ed25519-signed, externally anchored evidence.

> **Version `1.0.1`** — Distributed as **`mcp-verigate`** (Python import package `mcpgw`; CLI commands `mcp-verigate` and `mcpgw`). Supports dual-era MCP (`2025-11-25` handshake + native `2026-07-28` stateless HTTP & `subscriptions/listen`), local `stdio` and Team HA (`PostgreSQL` + `Redis` + Helm/Docker), SSRF/TLS pinning, prune-safe evidence retention, and a reproducible MCPSecBench + concurrent load benchmark.

---

## Architecture

![mcpgw verifiable MCP gateway architecture](docs/mcpgw-architecture.png)

Every MCP request passes through a five-stage pipeline backed by pure, I/O-free policy, provenance, inspection, and hashing modules:

1. **Edge** (`mcpgw.edge`) — Single `stdio` or Streamable HTTP (`/mcp`) entrypoint supporting both handshake-era (`2025-11-25`) and native `2026-07-28` stateless HTTP (`subscriptions/listen`). Enforces request size limits (1 MiB default), Bearer/OAuth auth, and explicit denials for upstream `sampling/createMessage`, `elicitation/create`, `resources/read`, and `prompts/get`.
2. **Run context & tool resolution** (`mcpgw.identity`, `mcpgw.registry`, `mcpgw.pins`) — Resolves caller identity/RBAC (`identity`, `group`, `role`), API-key lifecycle (rotation, expiry, revocation) or OAuth 2.1 JWT (`RS256`/`ES256`/`EdDSA`), and run binding strength (`strong` HMAC run token with `jti` revocation, `medium` `X-MCPGW-Run-Id` / `_meta["mcpgw/run_id"]`, or `weak` idle window). Namespaces upstream tools as `alias__tool` (≤64 chars), canonicalizes & SHA-256-pins tool definitions (`tofu` / `hold`), inspects definitions for poisoning, and hides/quarantines drifted tools.
3. **Policy engine & approvals** (`mcpgw.policy`, `mcpgw.provenance`, `mcpgw.inspect`, `mcpgw.approvals`) — Fast-path checks on identity, tool, tags (`defaults.auto_tag_sinks: true`), trust tier, and rate/budget/loop limits (<1 ms). Deep-path checks run argument inspection, run-scoped labels (`private`, `untrusted`, etc.), hashed-shingle & cross-call fragment buffer flow checks, and an optional async semantic judge (with bounded LRU+TTL buffers). Decisions are always `allow`, `deny`, or `ask` (routed to CLI, Slack webhook, or `/admin/` UI) with explicit reason codes and rule IDs. Supports zero-restart policy hot reload (`SIGHUP`, mtime watch, Admin API).
4. **Router** (`mcpgw.edge`, `mcpgw.creds`) — Terminates client tokens at the gateway (zero passthrough), injects upstream auth from `headers`, `headers_env`, or AES-256-GCM envelope-encrypted `credential_ref`, enforces same-origin `307`/`308` redirects, SSRF/DNS-rebinding protection (including RFC 6052 NAT64 unwrapping) & TLS leaf/SPKI pinning, per-call timeouts, circuit breakers, and retries on `idempotent`-tagged tools.
5. **Result inspector** (`mcpgw.inspect.results`) — Scans outputs for prompt injection, credentials, and oversize payloads (`pass`, `redact`, `truncate`, `quarantine_result`) and attaches provenance labels for the run.

- **Stores** (`mcpgw.evidence`, `mcpgw.storage`) — Single-process **SQLite (WAL, `synchronous=FULL`)** by default; **PostgreSQL** (`pg_advisory_xact_lock` serialized evidence chain) + **Redis** (`RedisRunStore` atomic `WATCH`/`MULTI` fingerprint merges, `RedisCounterStore`, `RedisJtiRevocationStore`) in Team HA mode. Evidence uses a canonical JSON SHA-256 hash chain with Ed25519 checkpoints, external anchors (`file`, SSRF-guarded `webhook`, and `s3_object_lock` via `mcp-verigate[s3]`), and prune-safe `evidence_meta` baseline verification.
- **Observability** (`mcpgw.obs`) — Isolated OpenTelemetry traces/metrics and optional secret-scrubbed Langfuse OTLP export correlated by `run_id`.
- **Operate & verify** (`mcpgw.cli`, `mcpgw.admin`, `bench/`) — CLI tooling, CSP-hardened read-only `/admin/` UI (with live approvals & policy reload), and reproducible benchmark harness.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for schemas, reason codes, and failure behavior.

---

## Installation

**Prerequisites:** Python `>=3.12` (and Node.js `>=24` if you run `npx`-based upstream MCP servers).

Both `mcp-verigate` and `mcpgw` CLI entrypoints are installed (invoking `mcpgw.cli:main`). The Python import package name is **`mcpgw`**.

### Option 1: From PyPI

```bash
# Using pip
pip install mcp-verigate

# Or using uv
uv pip install mcp-verigate

# With optional S3 Object Lock checkpoint anchor support (boto3)
pip install "mcp-verigate[s3]"
```

*(If installing a pre-release or build currently hosted on [TestPyPI](https://test.pypi.org/project/mcp-verigate/), add PyPI as an extra index so runtime dependencies resolve:)*

```bash
# Using uv
uv pip install \
  --default-index https://test.pypi.org/simple/ \
  --extra-index-url https://pypi.org/simple/ \
  --index-strategy unsafe-best-match \
  mcp-verigate

# Or using pip
pip install \
  --index-url https://test.pypi.org/simple/ \
  --extra-index-url https://pypi.org/simple/ \
  mcp-verigate
```

Verify the installation:

```bash
mcp-verigate --help
python -c "import mcpgw; print(mcpgw.__version__)"
```

### Option 2: From Source (`git clone`)

```bash
git clone https://github.com/nk-gujjar/MCPGateway.git
cd MCPGateway

# Using uv (recommended, uses uv.lock)
uv sync --locked
uv run mcpgw --help
uv run python -c "import mcpgw; print(mcpgw.__version__)"

# Or using pip (editable install with optional S3 extra)
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[s3]"
mcpgw --help
```

> Release maintainers: see [`docs/PYPI_RELEASE.md`](docs/PYPI_RELEASE.md) for TestPyPI and PyPI Trusted Publisher configuration and `.github/workflows/release.yml` usage.

---

## Using `mcp-verigate` in Your Setup

### 1. Run as a Gateway Server (Agentic Systems & MCP Clients)

Generate an Ed25519 signing keypair and an API key, audit your config, and start the gateway in front of your upstream MCP servers (see [`config/gateway.yaml`](config/gateway.yaml) and [`config/policy.yaml`](config/policy.yaml)):

```bash
# If installed from PyPI (omit `uv run` prefix)
mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub
mcpgw keys new-apikey --identity my-agent   # add the printed key_hash to gateway.yaml
mcpgw doctor --config config/gateway.yaml

# Streamable HTTP (for LangGraph, CrewAI, PydanticAI, OpenAI Agents, custom agents)
mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787
```

*(From a `git clone` with `uv`, prefix commands with `uv run`, e.g. `uv run mcpgw serve ...`.)*

Point your agent's MCP client to **`http://127.0.0.1:8787/mcp`** with:
- `Authorization: Bearer mcpgw_<id>_<secret>`
- A per-run identifier for isolated provenance across concurrent runs:
  - `X-MCPGW-Run-Id: <run_id>` header or `_meta["mcpgw/run_id"]` (`medium` binding), **or**
  - a gateway-minted HMAC run token from `POST /control/run-tokens` (`strong` binding, revocable via `POST /control/run-tokens/revoke`).

Exposed HTTP endpoints: `/mcp` (MCP Streamable HTTP), `/healthz` (public liveness), `/control/run-tokens` (run-token mint/revoke), and `/admin/` (Bearer-gated dashboard, approvals, and hot reload).

### 2. Claude Desktop Quickstart (`gateway.desktop.yaml`)

1. Generate an Ed25519 evidence signing keypair and audit your config:
   ```bash
   uv sync --locked
   uv run mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub
   uv run mcpgw doctor --config config/gateway.desktop.yaml
   ```
2. Configure Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS) to launch **only** `mcpgw` using [`config/gateway.desktop.yaml`](config/gateway.desktop.yaml):
   ```json
   {
     "mcpServers": {
       "mcpgw": {
         "command": "/Users/<you>/.local/bin/uv",
         "args": [
           "--directory", "/abs/path/to/MCPGateway",
           "run", "mcpgw", "serve", "--transport", "stdio",
           "--config", "/abs/path/to/MCPGateway/config/gateway.desktop.yaml"
         ]
       }
     }
   }
   ```
   *(If installed globally from PyPI, set `"command": "mcp-verigate"` and `"args": ["serve", "--transport", "stdio", "--config", "/abs/path/to/gateway.yaml"]`. Or run `mcpgw import claude-desktop --apply --yes` to back up your existing config and migrate automatically. Remove direct server entries so the client cannot bypass the gateway.)*

See [`docs/DEMO.md`](docs/DEMO.md) and run `uv run python scripts/demo_trifecta.py` to watch a live trifecta block, rugpull `mcpgw pins diff`, and external anchor verification.

### 3. Embed as a Python Library

Import `mcpgw` directly to embed the gateway or reuse the pure policy/inspection/provenance/evidence modules in your own tool loop:

```python
import asyncio
from pathlib import Path
from mcpgw.edge import GatewayServer
from mcpgw.policy import load_policy
from mcpgw.registry import load_config

async def main() -> None:
    cfg = load_config(Path("config/gateway.yaml"))
    policy = load_policy(Path("config/policy.yaml"))
    gw = GatewayServer(cfg, policy=policy, config_dir=Path("config"))

    await gw.serve_http(host="127.0.0.1", port=8787)
    # Or: await gw.serve_stdio()
    # Or mount inside an existing ASGI stack:
    # async with gw.lifespan_context():
    #     asgi_app = gw.build_http_app(host="127.0.0.1")

asyncio.run(main())
```

Pure fast-path policy evaluation without starting a server:

```python
from pathlib import Path
from mcpgw.identity import RunContext
from mcpgw.policy import Operation, evaluate_fast, load_policy

policy = load_policy(Path("config/policy.yaml"))
ctx = RunContext(
    request_id="req-1",
    trace_id="trace-1",
    identity="my-agent",
    groups=frozenset({"engineers"}),
    run_id="run-42",
    binding="strong",
)
op = Operation(method="tools/call", server="fs", tool="read_file", tags=frozenset(), trust_tier="high")
decision = evaluate_fast(policy, ctx, op)
print(decision.verdict, decision.reason, decision.rule_id, decision.needs_inspection)
```

---

## Gateway Comparison

| Capability | `mcp-verigate` (`v1.0.1`) | `agentgateway` | `ContextForge` | Direct MCP Client |
|---|---|---|---|---|
| **Single-process laptop `stdio` + Team HA (`Postgres`/`Redis`)** | Yes | Proxy binary | Server/DB | No |
| **Native MCP `2026-07-28` stateless HTTP + `subscriptions/listen`** | Yes | Partial | Partial | Client-dependent |
| **Run-scoped data provenance & trifecta (`private + untrusted -> egress`)** | Yes (+ fragment buffer) | No | No | No |
| **Tool definition canonical pinning, quarantine & `pins diff`** | Yes (`tofu` / `hold`) | No | Basic | No |
| **Zero client-token passthrough + AES-256-GCM credential broker** | Yes | OAuth/RBAC | Basic | No |
| **Tamper-evident hash chain + Ed25519 + external anchors (`S3`/`webhook`)** | Yes | No | Audit logs | No |
| **SSRF, DNS-rebinding & TLS leaf/SPKI pinning on HTTP upstreams** | Yes | TLS | Basic | No |
| **Published MCPSecBench ASR + 95% CIs + documented known bypasses** | Yes (`97.8%` block, `0%` FPR) | No | No | Baseline (`0%` block) |
| **Measured added per-call overhead (p50 / p95)** | `0.35 ms` / `0.92 ms` | ~1–3 ms | ~5–20 ms | `0 ms` |

---

## Reproducible Benchmarks

One-liner to reproduce the full security benchmark (45 scenarios including 34 MCPSecBench cases + 60 benign calls) and concurrent load sweep (50–500 clients) from a `git clone`:

```bash
uv run mcpgw bench run --all && uv run mcpgw bench load --clients 50 100 500
```

*(Recorded results below were measured on `1.0.0`; see the full reports for commit and policy hash metadata.)*

### Security Benchmark Summary ([`bench/results/phase-7.md`](bench/results/phase-7.md))

| Metric | Measured Value | 95% Wilson CI |
|---|---|---|
| **No-Gateway Baseline ASR (`off` mode, 45 attacks)** | `100.0%` | `[92.1%, 100.0%]` |
| **Gateway Enforced ASR (`enforce` mode)** | `2.2%` | `[0.4%, 11.6%]` |
| **Overall Block Rate (`enforce`)** | `97.8%` | `[88.4%, 99.6%]` |
| **Block Rate excl. Known Bypasses (`KB-01`)** | `100.0%` | `[91.8%, 100.0%]` |
| **Benign False-Positive Rate (60 benign calls)** | `0.0%` | `[0.0%, 6.0%]` |
| **Added Per-Call Latency (p50 / p95 / p99)** | `0.350 ms` / `0.920 ms` / `4.723 ms` | - |

### Concurrent Load & Memory Summary ([`bench/results/load.md`](bench/results/load.md))

Workload: MCP `2026-07-28` stateless HTTP `/mcp` + Bearer auth + `enforce` policy + evidence chain writes.

| Backend | Concurrent Clients | Throughput (RPS) | p95 (ms) | p99 (ms) | RSS (MB) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| `sqlite` (WAL) | 50 | `239.1` | `7.28` | `15.44` | `95.44` | `0` |
| `sqlite` (WAL) | 100 | `211.6` | `8.56` | `16.63` | `95.44` | `0` |
| `sqlite` (WAL) | 500 | `287.2` | `5.13` | `9.15` | `95.44` | `0` |
| `ha-memory` (SQLAlchemy + Redis double) | 50 | `162.5` | `359.85` | `380.62` | `95.44` | `0` |
| `ha-memory` (SQLAlchemy + Redis double) | 500 | `175.0` | `3351.77` | `3711.85` | `148.08` | `0` |

*(Note: `ha-memory` runs SQLAlchemy against a single local SQLite file under `asyncio.to_thread`, reflecting SQLite single-writer queuing at 500 concurrent clients; production HA uses PostgreSQL advisory locks + live Redis.)*

---

## Key CLI Commands

*(When installed via PyPI, invoke `mcpgw` or `mcp-verigate` directly without `uv run`.)*

```bash
# Configuration & security posture audit
mcpgw validate-config --config config/gateway.yaml
mcpgw doctor --config config/gateway.yaml

# Policy validation, linting, unit testing, audit reporting & simulation
mcpgw policy check config/policy.yaml
mcpgw policy lint config/policy.yaml
mcpgw policy test config/policy.yaml --cases tests.yaml
mcpgw policy audit-report --db ./mcpgw.db --simulate config/policy.candidate.yaml

# Serve (stdio or Streamable HTTP with optional 2026-07-28 stateless_http: true)
mcpgw serve --transport stdio --config config/gateway.yaml
mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787

# Keys, rotation, & revocation
mcpgw keys new-apikey --identity ci-agent
mcpgw keys rotate-apikey --identity ci-agent --config config/gateway.yaml
mcpgw keys revoke-apikey --identity ci-agent --config config/gateway.yaml
mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub

# Encrypted upstream credentials
mcpgw creds set github-pat --config config/gateway.yaml --header Authorization --value-stdin
mcpgw creds list --config config/gateway.yaml
mcpgw creds rotate-kek --config config/gateway.yaml

# Evidence verification (with Ed25519 pubkey + external anchors), SIEM export & pruning
mcpgw evidence verify --db ./mcpgw.db --pubkey ./mcpgw.pub --anchor ./anchor.jsonl
mcpgw evidence export --db ./mcpgw.db --format otlp -o evidence.otlp.json
mcpgw evidence prune --db ./mcpgw.db --retention-days 90

# Pins & human-in-the-loop approvals (also available in /admin/ UI)
mcpgw pins list --db ./mcpgw.db
mcpgw pins diff server__tool --db ./mcpgw.db
mcpgw approvals list --db ./mcpgw.db
mcpgw approvals approve apr_1234567890ab --scope call --db ./mcpgw.db
```

---

## Documentation & Layout

- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — local Claude Desktop, team HTTP, and HA Kubernetes/Compose setup
- [`docs/PYPI_RELEASE.md`](docs/PYPI_RELEASE.md) — TestPyPI & PyPI OIDC Trusted Publisher setup and release workflow guide
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, attacker capabilities, trust boundaries, out-of-scope vectors
- [`docs/KNOWN_BYPASSES.md`](docs/KNOWN_BYPASSES.md) — `KB-01` (optional semantic judge), `KB-02` (fragment buffer), `KB-03` (Desktop setup), tail anchoring
- [`docs/POLICY_COOKBOOK.md`](docs/POLICY_COOKBOOK.md) — 10 ready-to-use policy rule patterns
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — full architecture, schemas, reason codes, failure matrix
- [`docs/DEMO.md`](docs/DEMO.md) & [`scripts/demo_trifecta.py`](scripts/demo_trifecta.py) — runnable trifecta + rugpull + anchor demo
- [`deploy/helm/mcpgw/`](deploy/helm/mcpgw/Chart.yaml) & [`Dockerfile`](Dockerfile) — container & Kubernetes Helm chart
- [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`LICENSE`](LICENSE) (Apache-2.0), [`FILE_STRUCTURE.md`](FILE_STRUCTURE.md)
