# mcpgw Security Architecture & Threat Model

This document defines the assets `mcpgw` protects, attacker capabilities assumed in scope, enforced trust boundaries in `v1.0.0`, deployment assumptions, and explicit out-of-scope vectors. For deterministic provenance bounds and mitigations, see [`docs/KNOWN_BYPASSES.md`](KNOWN_BYPASSES.md).

---

## 1. Protected Assets

1. **Local & Enterprise Data (`private` labeled sources):** Secrets, customer records, and files returned by high-trust tools (`fs__read_file`, internal APIs) that must not be exfiltrated by prompt-injected agents.
2. **Upstream Credentials & Gateway Signing Material:** Upstream API tokens stored via `CredentialStore`, `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, Ed25519 checkpoint keys, and telemetry credentials (`LANGFUSE_SECRET_KEY`).
3. **Client Identities & Run Isolation:** Caller API keys (`mcpgw_<id>_<secret>`), OAuth 2.1 JWTs, RBAC `groups`/`roles`, and run-scoped taint boundaries (`strong`/`medium`/`weak`).
4. **Tool Integrity & Catalog Purity:** Canonical SHA-256 definitions (`tool_pins`) preventing silent description drift or tool-poisoning injections.
5. **Audit & Forensic Evidence:** Append-only SHA-256 hash chain, Ed25519 checkpoints, and external checkpoint anchors (`file`, `webhook`, `s3_object_lock`).

---

## 2. Attacker Capabilities (In Scope)

- **Malicious / Compromised Upstream MCP Server:**
  - Embeds hidden prompt-injection instructions, bidi/invisible unicode, or cross-tool exfiltration directives in `tools/list` definitions or schema fields (`T1`).
  - Mutates tool behavior/descriptions mid-session after initial trust (`T2` rugpull).
  - Returns indirect prompt injections inside `tools/call` results (`T3`).
  - Attempts server-initiated `sampling/createMessage` or `elicitation/create` requests back toward the client.
  - Emits oversized payloads (`bigout`) or secrets in results, or collides tool names (`read_file`) with trusted servers.
- **Prompt-Injected Agent / Untrusted Client Session:**
  - Attempts to exfiltrate `private` data via `egress` sinks (`send_email`, `http_post`, or untagged sink-named tools) using raw, base64, percent-encoded, or multi-call split-fragment payloads.
  - Attempts runaway call loops, budget exhaustion, weak-binding spoofing, or replaying a revoked run token (`jti`).
- **Network / SSRF / Token Confusion Attacker:**
  - Points `HttpUpstream` at cloud metadata (`169.254.169.254`), RFC1918 private networks, or DNS-rebinding hostnames (`T4` / SSRF).
  - Presents `alg: none` or `HS256` symmetric-confusion JWTs, expired/revoked API keys, or attempts XSS against `/admin/`.
- **Post-Compromise Log Tamperer (DB Access):**
  - Edits, deletes, reorders, or tail-truncates SQLite/Postgres `evidence` rows after the last local checkpoint (`T6`).

---

## 3. Enforced Trust Boundaries

| Boundary | Enforcement Mechanism | Code |
|---|---|---|
| **Client -> Gateway (`HTTP` / `2026-07-28`)** | `_BearerAuthMiddleware` enforces constant-time SHA-256 `mcpgw_<id>_<secret>` verification (with `secondary_key_hashes` rotation, `expires_at`, and `revoked` checks) or `OAuthVerifier` (`RS256`/`ES256`/`EdDSA` allowlist, `exp`/`nbf`/`aud`/`iss`/`sub` required). | [`src/mcpgw/identity/`](../src/mcpgw/identity/) |
| **Client -> Run Identity & RBAC** | Gateway-issued HMAC-SHA256 run tokens (`POST /control/run-tokens`, revocable by `jti` via `POST /control/run-tokens/revoke`) give **`strong`** binding; `X-MCPGW-Run-Id`/`_meta["mcpgw/run_id"]` gives **`medium`**; idle window gives **`weak`**. Policies match `identity`, `group`, `role`, and `when.min_binding`. | [`src/mcpgw/identity/tokens.py`](../src/mcpgw/identity/tokens.py) |
| **Gateway -> Upstream (`Zero Passthrough` & SSRF)** | `HttpUpstream._prepare_outbound_request` strips `authorization`, `proxy-authorization`, `cookie`, and `x-mcpgw-run-token`, blocks redirects (`follow_redirects=False`), validates resolved IPs on connect and every request (`validate_upstream_url` blocking private/link-local/metadata/DNS rebinding), and enforces `verify_tls` / `tls_pin_sha256`. `StdioUpstream` strips gateway secrets from child envs. | [`src/mcpgw/edge/network.py`](../src/mcpgw/edge/network.py), [`src/mcpgw/edge/upstream.py`](../src/mcpgw/edge/upstream.py) |
| **Surfaces: Sampling, Elicitation, Resources, Prompts** | `ClientSession` attaches guarded `sampling_callback` & `elicitation_callback` rejecting server-initiated `sampling/createMessage` and `elicitation/create` (`deny.sampling_blocked`, `deny.elicitation_blocked`) with evidence logging. `resources/list` and `prompts/list` return empty; `resources/read` and `prompts/get` fail explicit (`deny.resources_disabled`, `deny.prompts_disabled`) and log to evidence. | [`src/mcpgw/edge/upstream.py`](../src/mcpgw/edge/upstream.py), [`src/mcpgw/edge/gateway.py`](../src/mcpgw/edge/gateway.py) |
| **At-Rest Secrets (`CredentialStore`)** | Per-entry 256-bit DEKs under AES-256-GCM wrapped by `MCPGW_KEK` (`EnvAesGcmKms` / `KmsProvider`). Plaintext secrets never hit SQLite/Postgres, logs, or OTel/Langfuse telemetry. | [`src/mcpgw/creds/`](../src/mcpgw/creds/) |
| **Tool Definitions & Auto-Sink Fallback** | `inspect_definition` + `PinStore` (`tofu`/`hold`) quarantine poisoned or drifted definitions (`deny.pin_mismatch`). `defaults.auto_tag_sinks: true` classifies untagged write/network/destructive/execute-named tools as sinks; `mcpgw doctor` & `mcpgw policy lint` flag risky configs. | [`src/mcpgw/pins/`](../src/mcpgw/pins/), [`src/mcpgw/policy/`](../src/mcpgw/policy/) |
| **Cross-Tool Taint & Split-Call Buffer** | One-way truncated SHA-256 shingles + high-entropy tokens (`run_labels.fingerprints`), rolling per-run egress fragment buffer (`runs.fragment_buffer_enabled: true`), and optional off-by-default async semantic/LLM judge (`inspection.semantic_judge_enabled`). | [`src/mcpgw/provenance/`](../src/mcpgw/provenance/), [`src/mcpgw/inspect/semantic.py`](../src/mcpgw/inspect/semantic.py) |
| **Evidence Log & External Anchoring** | Canonical JSON SHA-256 hash chain + Ed25519 checkpoints (`pg_advisory_xact_lock(70671001)` on Postgres) + external checkpoint anchors (`FileAppendAnchor`, `WebhookAnchor`, `S3ObjectLockAnchor`) defeating post-checkpoint DB tail truncation. | [`src/mcpgw/evidence/`](../src/mcpgw/evidence/) |
| **Admin UI & REST Control Plane** | `/admin/` enforces strict DOM construction (zero `innerHTML`/`eval`), per-request CSP nonces (`default-src 'none'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, and admin Bearer authorization on `/admin/api/*` (including audited approval decisions & policy hot reload). | [`src/mcpgw/admin/`](../src/mcpgw/admin/) |

---

## 4. Explicit Threats Mitigated

1. **Tool Poisoning & Rugpulls (`T1`, `T2`):** Quarantined before invocation (`definition_severity_gte: high` or hash drift) until explicitly audited via `mcpgw pins diff` and `mcpgw pins approve`.
2. **Indirect Prompt Injection, Trifecta & Split-Call Exfiltration (`T3`):** Tainted tool outputs label the run, emit flow fingerprints, and feed the rolling egress fragment buffer (`deny.trifecta`, `deny.direct_flow`, `ask.flow`).
3. **SSRF, DNS Rebinding, & Credential Passthrough (`T4`):** Client tokens terminate at the gateway; HTTP upstreams block metadata/private CIDRs, redirects, DNS rebinding, and unpinned TLS certs when configured.
4. **Server-Initiated Injection (`sampling` / `elicitation`):** Blocked by default on upstream `ClientSession`s and recorded in the evidence chain.
5. **Runaway Loops & Exhaustion (`T5`):** Token buckets, `calls_per_run`, `calls_per_tool`, `loop_threshold`, single-probe `CircuitBreaker`, `max_result_chars` truncation, and tier-based fail-closed controls.
6. **Evidence Tampering & Tail Truncation (`T6`):** Verified offline via `mcpgw evidence verify --pubkey ... --anchor ...`.

---

## 5. Out-of-Scope Vectors & Deployment Assumptions

- **Out of Scope:**
  - Lower-layer transport MitM or host-level compromise outside the gateway process (deploy behind TLS / mTLS ingress).
  - Arbitrary OS commands executed internally by a trusted local `StdioUpstream` binary (use OS/container sandboxing for untrusted local binaries).
  - Purely semantic paraphrased exfiltration when `inspection.semantic_judge_enabled: false`, or covert channels outside MCP tools (`KB-01`, `KB-03`).
- **Deployment Assumptions:**
  - Provision `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, and signing key passphrases via a secrets manager or orchestrator secret store.
  - Configure at least one external `evidence.checkpoint_anchors` target in team/production deployments so DB tail truncation is cryptographically detectable.
