# mcp-verigate

[![CI](https://github.com/nk-gujjar/MCPGateway/actions/workflows/ci.yml/badge.svg)](https://github.com/nk-gujjar/MCPGateway/actions/workflows/ci.yml)
[![TestPyPI](https://img.shields.io/badge/TestPyPI-mcp--verigate-orange.svg)](https://test.pypi.org/project/mcp-verigate/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](pyproject.toml)
[![MCP Spec 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28%20%7C%202025--11--25-green.svg)](docs/ARCHITECTURE.md)

A **verifiable MCP gateway**: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, deterministic policy enforcement, encrypted credential brokering, and Ed25519-signed, externally anchored evidence.

> **Version `1.0.0`** — Distributed as **`mcp-verigate`** (Python import package `mcpgw`; CLI commands `mcp-verigate` and `mcpgw`). Supports dual-era MCP (`2025-11-25` handshake + native `2026-07-28` stateless HTTP & `subscriptions/listen`), local `stdio` and Team HA (`PostgreSQL` + `Redis` + Helm/Docker), SSRF/TLS pinning, and a reproducible MCPSecBench + concurrent load benchmark.

---

## Installation

### From TestPyPI

The package is currently published on [TestPyPI (`mcp-verigate`)](https://test.pypi.org/project/mcp-verigate/). Because runtime dependencies are hosted on PyPI, include PyPI as an extra index:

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

Both `mcp-verigate` and `mcpgw` CLI entrypoints are installed (invoking `mcpgw.cli:main`). Verify the installation:

```bash
mcp-verigate --help
python -c "import mcpgw; print(mcpgw.__version__)"
```

### From Source

```bash
uv sync --locked
```

> Release maintainers: see [`docs/PYPI_RELEASE.md`](docs/PYPI_RELEASE.md) for TestPyPI and PyPI Trusted Publisher configuration and `.github/workflows/release.yml` usage.

---

## Claude Desktop Quickstart (`gateway.desktop.yaml`)

1. Install & generate an Ed25519 evidence signing keypair:
   ```bash
   uv sync --locked
   uv run mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub
   ```
2. Audit your configuration with `mcpgw doctor`:
   ```bash
   uv run mcpgw doctor --config config/gateway.desktop.yaml
   ```
3. Configure Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS) to launch **only** `mcpgw` using [`config/gateway.desktop.yaml`](config/gateway.desktop.yaml):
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
   *(Or run `uv run mcpgw import claude-desktop --apply --yes` to back up your existing config and migrate automatically.)*

See [`docs/DEMO.md`](docs/DEMO.md) and run `uv run python scripts/demo_trifecta.py` to watch a live trifecta block, rugpull `mcpgw pins diff`, and external anchor verification.

---

## Gateway Comparison

| Capability | `mcp-verigate` (`v1.0.0`) | `agentgateway` | `ContextForge` | Direct MCP Client |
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

One-liner to reproduce the full security benchmark (45 scenarios including 34 MCPSecBench cases + 60 benign calls) and concurrent load sweep (50–500 clients):

```bash
uv run mcpgw bench run --all && uv run mcpgw bench load --clients 50 100 500
```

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

```bash
# Configuration & security posture audit
uv run mcpgw validate-config --config config/gateway.yaml
uv run mcpgw doctor --config config/gateway.yaml

# Policy validation, linting, unit testing, audit reporting & simulation
uv run mcpgw policy check config/policy.yaml
uv run mcpgw policy lint config/policy.yaml
uv run mcpgw policy test config/policy.yaml --cases tests.yaml
uv run mcpgw policy audit-report --db ./mcpgw.db --simulate config/policy.candidate.yaml

# Serve (stdio or Streamable HTTP with optional 2026-07-28 stateless_http: true)
uv run mcpgw serve --transport stdio --config config/gateway.yaml
uv run mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787

# Keys, rotation, & revocation
uv run mcpgw keys new-apikey --identity ci-agent
uv run mcpgw keys rotate-apikey --identity ci-agent --config config/gateway.yaml
uv run mcpgw keys revoke-apikey --identity ci-agent --config config/gateway.yaml
uv run mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub

# Evidence verification (with Ed25519 pubkey + external anchors), SIEM export & pruning
uv run mcpgw evidence verify --db ./mcpgw.db --pubkey ./mcpgw.pub --anchor ./anchor.jsonl
uv run mcpgw evidence export --db ./mcpgw.db --format otlp -o evidence.otlp.json
uv run mcpgw evidence prune --db ./mcpgw.db --retention-days 90

# Pins & human-in-the-loop approvals (also available in /admin/ UI)
uv run mcpgw pins list --db ./mcpgw.db
uv run mcpgw pins diff server__tool --db ./mcpgw.db
uv run mcpgw approvals list --db ./mcpgw.db
uv run mcpgw approvals approve apr_1234567890ab --scope call --db ./mcpgw.db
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
