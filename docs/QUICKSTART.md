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

## 2. Import an Existing Claude Desktop Setup (Recommended for Local Use)

Discover all non-`mcpgw` servers from `claude_desktop_config.json`, generate `config/gateway.imported.yaml` and a starter `policy.yaml`, and print the replacement entry without mutating your original file until confirmed:

```bash
uv run mcpgw import claude-desktop \
  --out-config ./config/gateway.imported.yaml \
  --out-policy ./config/policy.yaml
```

To create a timestamped `.bak.<timestamp>` backup and atomically swap `claude_desktop_config.json` to route everything through `mcpgw`:

```bash
uv run mcpgw import claude-desktop \
  --out-config ./config/gateway.imported.yaml \
  --apply --yes
```

Validate before starting:

```bash
uv run mcpgw validate-config --config ./config/gateway.imported.yaml
uv run mcpgw serve --transport stdio --config ./config/gateway.imported.yaml
```

---

## 3. Team HTTP Mode (OAuth 2.1 + Strong Run Tokens + Credential Broker)

### Configure a Master KEK & Encrypt Upstream Credentials

Never store plaintext upstream tokens in `gateway.yaml`. Encrypt them with AES-256-GCM envelope encryption via a KEK in `MCPGW_KEK`:

```bash
export MCPGW_KEK="replace-with-strong-32byte-or-passphrase-secret"
export MCPGW_RUN_TOKEN_SECRET="replace-with-strong-run-token-hmac-secret"

uv run mcpgw creds set github-pat \
  --config ./config/gateway.yaml \
  --header Authorization \
  --value "Bearer ghp_your_upstream_token"

uv run mcpgw creds list --config ./config/gateway.yaml
```

Rotate the KEK at any time without exposing plaintext or rewriting client configs:

```bash
export MCPGW_NEXT_KEK="new-master-kek-secret"
uv run mcpgw creds rotate-kek \
  --config ./config/gateway.yaml \
  --key-id kek-v2 \
  --new-kek-env MCPGW_NEXT_KEK
```

### Enable OAuth 2.1 & Start HTTP Mode

Add an `oauth` block (referencing your IdP `audience`, `issuer`, and `jwks_url` or `jwks_static`) plus `credential_ref: github-pat` on the HTTP upstream in `gateway.yaml`, then launch:

```bash
uv run mcpgw serve --transport http --config ./config/gateway.yaml --host 127.0.0.1 --port 8787
```

- **Liveness:** `GET /healthz` (unauthenticated JSON status & upstream circuit state)
- **Read-Only Admin UI:** `GET /admin/` (CSP nonce-hardened, zero inline mutations; `/admin/api/*` requires Bearer token in `control.admin_groups` / `control.admin_identities`)
- **Strong Run Token Minting:** Authenticated clients call `POST /control/run-tokens` and attach `X-MCPGW-Run-Token` (or `_meta["mcpgw/run_token"]`) to elevate binding from `medium` to `strong`.

---

## 4. Team Multi-Replica Deployment (Postgres + Redis via Docker Compose)

```bash
MCPGW_KEK="..." MCPGW_RUN_TOKEN_SECRET="..." docker compose up -d --build
```

- **Postgres (`storage.url: postgresql://...`)** hosts `evidence`, `checkpoints`, `tool_pins`, `approvals`, `runs`, `run_labels`, and `credentials`, serializing evidence chain appends with PostgreSQL advisory lock `70671001`.
- **Redis (`storage.redis.url: redis://...`)** synchronizes active run labels/fingerprints and per-run/per-tool/loop budgets across replicas.

---

## 5. Verify & Audit

```bash
uv run mcpgw evidence verify --db ./mcpgw.db --pubkey ./mcpgw.pub
uv run mcpgw pins list --db ./mcpgw.db
uv run mcpgw approvals list --db ./mcpgw.db
uv run mcpgw bench run --all
```
