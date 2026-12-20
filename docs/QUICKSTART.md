# mcpgw Quickstart

Run one local or team MCP gateway in front of all upstream MCP servers with tool pinning, run-scoped flow policy, encrypted credential brokering, and tamper-evident evidence logging.

---

## 1. Install & Prepare

Prerequisites: **Python 3.12+**, [`uv`](https://docs.astral.sh/uv/), and **Node.js `>=24`** (for official `npx` MCP servers).

```bash
uv sync --locked
uv run mcpgw keys init --priv ./mcpgw.key --pub ./mcpgw.pub
```

---

## 2. Claude Desktop Quickstart (Exact `gateway.desktop.yaml` Setup)

Edit [`config/gateway.desktop.yaml`](../config/gateway.desktop.yaml) paths if needed, validate and audit your config with `mcpgw doctor`, then add **only** `mcpgw` to your `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`):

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

Or auto-import an existing `claude_desktop_config.json` (creates a timestamped `.bak.<timestamp>` backup first):

```bash
uv run mcpgw import claude-desktop \
  --out-config ./config/gateway.imported.yaml \
  --out-policy ./config/policy.yaml \
  --apply --yes
```

> [!TIP]
> **Concurrent Tasks & Weak Binding (`KB-03`):** Stock Claude Desktop `stdio` sessions use `weak` idle-window binding. Keep `runs.idle_window_s` tight (e.g. `300`), remove direct server entries from `claude_desktop_config.json` so Claude cannot bypass the gateway, and use HTTP mode with `POST /control/run-tokens` (`strong` binding) when running multiple concurrent agent workflows.

---

## 3. Policy Tooling, Doctor, & Hot Reload

```bash
# Audit gateway.yaml + policy.yaml + registered pins for untagged sinks & SSRF/TLS gaps
uv run mcpgw doctor --config config/gateway.yaml

# Static lint & declarative policy unit tests
uv run mcpgw policy lint config/policy.yaml
uv run mcpgw policy test config/policy.yaml --cases tests/my_policy_cases.yaml

# Summarize what audit mode would have blocked & simulate a candidate policy
uv run mcpgw policy audit-report --db ./mcpgw.db --simulate config/policy.candidate.yaml

# Hot reload policy.yaml without restarting (file mtime watch, SIGHUP, or Admin API)
kill -HUP $(pgrep -f "mcpgw serve")
```

See [`docs/POLICY_COOKBOOK.md`](POLICY_COOKBOOK.md) for 10 ready-to-use rule patterns.

---

## 4. Team HTTP Mode (Stateless 2026-07-28, OAuth 2.1, Run Tokens, & Credential Broker)

### Configure a Master KEK & Encrypt Upstream Credentials

```bash
export MCPGW_KEK="replace-with-strong-32byte-or-passphrase-secret"
export MCPGW_RUN_TOKEN_SECRET="replace-with-strong-run-token-hmac-secret"

# Single header from stdin (avoids shell history exposure)
printf 'Bearer ghp_your_upstream_token' | uv run mcpgw creds set github-pat \
  --config ./config/gateway.yaml \
  --header Authorization \
  --value-stdin

# Multi-header credential (repeatable --set-header / --set-header-env, or --headers-json-stdin)
uv run mcpgw creds set github-pat \
  --config ./config/gateway.yaml \
  --set-header-env Authorization=GITHUB_AUTH_HEADER \
  --set-header "X-MCP-Readonly: true"
```

### Remote Authenticated HTTP MCP Servers (e.g., GitHub)

`mcpgw` supports `${VAR}` / `${VAR:-default}` expansion in `gateway*.yaml`, non-secret `headers`, env-sourced `headers_env`, encrypted `credential_ref` (failing loudly with `error.upstream_auth` if missing), and safe same-origin `307`/`308` redirects (`allow_redirects: true`, SSRF-checked on every hop). On DNS64/NAT64 networks (`64:ff9b::/96`), embedded public IPv4 targets are allowed while embedded loopback, private, and link-local addresses stay blocked.

```yaml
servers:
  - alias: github
    transport: http
    url: https://api.githubcopilot.com/mcp/
    trust_tier: medium
    allow_private_networks: false
    credential_ref: github-pat          # or use headers_env: { Authorization: GITHUB_AUTH_HEADER }
    headers:
      X-MCP-Toolsets: "repos,issues,pull_requests"
      X-MCP-Readonly: "true"
```

In `enforce` mode, add a matching allow rule in `policy.yaml` (otherwise `defaults.decision: deny` hides the server's tools from clients). Run `uv run mcpgw doctor --config <path>` to catch plaintext auth headers in `headers:`, unset `headers_env` vars, and missing `credential_ref` entries.

### Start HTTP Mode (with optional `listen.stateless_http: true` for 2026-07-28)

```bash
uv run mcpgw serve --transport http --config ./config/gateway.yaml --host 127.0.0.1 --port 8787
```

- **Liveness:** `GET /healthz` (public)
- **Admin Control Plane UI:** `GET /admin/` (CSP nonce-hardened; prompts for your Bearer token before querying `/admin/api/overview` when auth is enabled, shows `policy_version`, `tool_count`, per-upstream `auth_mode`/`auth_status` and `registered` state, pin hashes, approval metadata, enriched decision details including `deny.auth` request paths, approval actions, and policy hot reload)
- **Admin REST API (Bearer admin auth):** `GET /admin/api/{overview,health,pins,approvals,decisions}`, `POST /admin/api/approvals/{id}/{approve|deny}`, `POST /admin/api/policy/reload`
- **Run-Token Lifecycle:** `POST /control/run-tokens` mints a `strong` HMAC token (`jti`); `POST /control/run-tokens/revoke` revokes a compromised `jti` immediately.
- **API Key Rotation & Revocation:**
  ```bash
  uv run mcpgw keys rotate-apikey --identity ci-agent --config ./config/gateway.yaml
  uv run mcpgw keys revoke-apikey --identity ci-agent --config ./config/gateway.yaml
  ```
- **Langfuse tracing:** Setting `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` / `LANGFUSE_BASE_URL` alone does not activate export — also set `observability.langfuse_enabled: true` in your gateway YAML. Currently `tools/call` spans (scrubbed, grouped by `run_id`) are exported to Langfuse; `deny.auth`, upstream startup/auth errors, pin quarantines, and admin actions stay in the evidence log and stderr logs.

---

## 5. Multi-Replica HA Deployment (Docker Compose / Helm)

Copy [`.env.example`](../.env.example) to `.env` and fill in strong, unique values for all required secrets (`POSTGRES_PASSWORD`, `DATABASE_URL`, `REDIS_URL`, `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, `MCPGW_ADMIN_KEY_HASH`):

```bash
cp .env.example .env
# Edit .env with unique secrets (use `openssl rand -hex 32` and `mcpgw keys new-apikey`)
docker compose up -d --build
```

Store encrypted upstream credentials against Postgres from inside the running container (then restart so `mcpgw` connects):

```bash
printf 'Bearer <YOUR_GITHUB_PAT>' | docker compose exec -T mcpgw \
  mcpgw creds set github-pat --config /etc/mcpgw/gateway.yaml --header Authorization --value-stdin
docker compose restart mcpgw
```

> [!NOTE]
> **`.env` & Postgres tips:**
> - **URL-encode special characters in `DATABASE_URL` only** (e.g., `@` → `%40`). Keep `POSTGRES_PASSWORD`, `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, and `MCPGW_SIGNING_PASSPHRASE` raw (escape `$` as `$$` for Docker Compose if used).
> - **Changing `POSTGRES_PASSWORD` on an existing volume:** `postgres:16-alpine` ignores `POSTGRES_PASSWORD` once `mcpgw_pg` is initialized. Run `ALTER USER` inside Postgres or reset locally with `docker compose down -v` and re-seed `creds set`.

`docker-compose.yml` mounts [`config/gateway.docker.yaml`](../config/gateway.docker.yaml) (which expands all secrets from `.env` via `${VAR}` placeholders), connecting `mcpgw` to Postgres, Redis, `sample-upstream` (`allow_private_networks: true`), and optional remote HTTPS upstreams like `github` (`allow_private_networks: false`). For Kubernetes HA deployment, see the Helm chart in [`deploy/helm/mcpgw/`](../deploy/helm/mcpgw/Chart.yaml).

---

## 6. Evidence Verification, External Anchors, & SIEM Export

```bash
# Verify hash chain, Ed25519 checkpoints, and external witness anchors
uv run mcpgw evidence verify --db ./mcpgw.db --pubkey ./mcpgw.pub --anchor ./anchor.jsonl

# Export canonical JSONL or SIEM-ready OTLP/JSON logs
uv run mcpgw evidence export --db ./mcpgw.db --include-checkpoints -o evidence.jsonl
uv run mcpgw evidence export --db ./mcpgw.db --format otlp -o evidence.otlp.json

# Prune expired evidence records beyond retention window
uv run mcpgw evidence prune --db ./mcpgw.db --retention-days 90

# Reproduce security & concurrent load benchmarks
uv run mcpgw bench run --all
uv run mcpgw bench load --clients 50 100 500
```
