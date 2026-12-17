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

uv run mcpgw creds set github-pat \
  --config ./config/gateway.yaml \
  --header Authorization \
  --value "Bearer ghp_your_upstream_token"
```

### Start HTTP Mode (with optional `listen.stateless_http: true` for 2026-07-28)

```bash
uv run mcpgw serve --transport http --config ./config/gateway.yaml --host 127.0.0.1 --port 8787
```

- **Liveness:** `GET /healthz`
- **Admin Control Plane UI:** `GET /admin/` (CSP nonce-hardened; supports viewing decisions/pins/health, approving/denying pending approvals, and hot-reloading policy with Bearer admin auth)
- **Run-Token Lifecycle:** `POST /control/run-tokens` mints a `strong` HMAC token (`jti`); `POST /control/run-tokens/revoke` revokes a compromised `jti` immediately.
- **API Key Rotation & Revocation:**
  ```bash
  uv run mcpgw keys rotate-apikey --identity ci-agent --config ./config/gateway.yaml
  uv run mcpgw keys revoke-apikey --identity ci-agent --config ./config/gateway.yaml
  ```

---

## 5. Multi-Replica HA Deployment (Docker Compose / Helm)

```bash
MCPGW_KEK="..." MCPGW_RUN_TOKEN_SECRET="..." docker compose up -d --build
```

`docker-compose.yml` mounts [`config/gateway.docker.yaml`](../config/gateway.docker.yaml), which connects `mcpgw` to Postgres, Redis, and the `sample-upstream` HTTP MCP service (`allow_private_networks: true` for Docker bridge DNS resolution). For Kubernetes HA deployment, see the Helm chart in [`deploy/helm/mcpgw/`](../deploy/helm/mcpgw/Chart.yaml).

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
