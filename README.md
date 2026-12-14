# mcpgw

A verifiable MCP gateway: one MCP endpoint in front of every MCP server a client uses, with run-scoped provenance, tool definition pinning, policy enforcement, and signed hash-chained evidence.

> **Status:** `v1.0.0` — Phase 8 Complete (Team HTTP mode, OAuth 2.1 JWTs, strong run tokens, envelope-encrypted credential broker, Postgres/SQLAlchemy & Redis HA storage, read-only Admin UI, Claude Desktop importer, Docker packaging, and full security/benchmark suite).

## Scope Notes (v1 / Phase 2)

- **Tools only:** `tools/list` and `tools/call` are aggregated, filtered by fast-path policy, and routed using `alias__tool` namespacing.
- **Resources and prompts are not proxied:** `resources/list` and `prompts/list` intentionally return empty lists in v1.

## Development

Prerequisites: Python 3.12, [`uv`](https://docs.astral.sh/uv/), and Node.js (`>=24` for `@modelcontextprotocol/server-*` 2.x).

```bash
uv sync
./testfleet/make_repo.sh
make lint typecheck test
```

## Usage

```bash
# Generate an API key and SHA-256 hash for HTTP clients
uv run mcpgw keys new-apikey --identity ci-agent

# Generate an Ed25519 signing keypair for evidence checkpoints (private key mode 0600)
uv run mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub

# Validate gateway and policy YAML configurations
uv run mcpgw validate-config --config config/gateway.yaml
uv run mcpgw policy check config/policy.yaml

# Run over stdio (Path A for Claude Desktop; stdout carries MCP messages only)
uv run mcpgw serve --transport stdio --config config/gateway.yaml

# Run over Streamable HTTP at /mcp (Path B for Claude Desktop via mcp-remote)
uv run mcpgw serve --transport http --config config/gateway.yaml --host 127.0.0.1 --port 8787

# Inspect, export, and cryptographically verify the tamper-evident evidence log
uv run mcpgw evidence tail --db ./mcpgw.db -n 20
uv run mcpgw evidence verify --db ./mcpgw.db --pubkey ./mcpgw.pub
uv run mcpgw evidence export --db ./mcpgw.db --include-checkpoints -o evidence.jsonl

# Optional Langfuse telemetry: set LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY, and LANGFUSE_BASE_URL in .env
# and set observability.langfuse_enabled: true in gateway.yaml (enabled in config/gateway.desktop.yaml).

# Run the Phase 7 security & benign replay verification benchmark (`bench/results/phase-7.{json,md}`)
uv run mcpgw bench run --all
uv run mcpgw bench record --db ./mcpgw.db --out ./recorded_session.yaml
uv run mcpgw bench replay ./recorded_session.yaml

# Import an existing Claude Desktop config with backup
uv run mcpgw import claude-desktop --out-config ./config/gateway.imported.yaml

# Encrypt and manage upstream credentials (never stored in plaintext)
uv run mcpgw creds set github-pat --config ./config/gateway.yaml --header Authorization --value "Bearer ..."
uv run mcpgw creds list --config ./config/gateway.yaml
uv run mcpgw creds rotate-kek --config ./config/gateway.yaml --key-id kek-v2 --new-kek-env MCPGW_NEXT_KEK

# Team HTTP endpoints:
# - GET /healthz (unauthenticated readiness/liveness)
# - GET /admin/ & /admin/api/* (read-only security dashboard, CSP-hardened)
# - POST /control/run-tokens (mint strong-bound HMAC run token)

# Inspect, diff, and approve/reject pinned tool definitions
uv run mcpgw pins list --db ./mcpgw.db
uv run mcpgw pins diff server__tool --db ./mcpgw.db
uv run mcpgw pins approve server__tool --db ./mcpgw.db

# Review and decide pending human-in-the-loop approvals
uv run mcpgw approvals list --db ./mcpgw.db
uv run mcpgw approvals approve apr_1234567890ab --scope call --db ./mcpgw.db
uv run mcpgw approvals deny apr_1234567890ab --db ./mcpgw.db
```

## Layout

- `src/mcpgw/` — gateway source package (`edge`, `registry`, `identity`, `policy`, `pins`, `inspect`, `provenance`, `approvals`, `evidence`, `obs`, `creds`, `storage`, `admin`, `cli`)
- `config/` — gateway and policy YAML files (`gateway.yaml`, `policy.yaml`)
- `testfleet/benign/` — pinned launchers for the 7 official reference MCP servers
- `testfleet/adversarial/` — 7 adversarial MCP servers built with the official Python MCP SDK
- `testfleet/sandbox/` — sandbox data with synthetic `CANARY-*` files
- `tests/` — unit, hypothesis, integration, adversarial, and performance tests plus `tests/harness.py`
- `bench/` — direct-call baseline and per-phase benchmark results
- `docs/` — architecture specification, phased build plan, quickstart (`QUICKSTART.md`), threat model (`THREAT_MODEL.md`), and known bypasses (`KNOWN_BYPASSES.md`)
- `FILE_STRUCTURE.md` — detailed file-by-file repository inventory
