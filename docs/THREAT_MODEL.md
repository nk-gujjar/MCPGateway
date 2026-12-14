# mcpgw Security Architecture & Threat Model

This document summarizes what `mcpgw` defends against, the trust boundaries enforced in `v1.0.0`, assumptions required for deployment, and documented limits. For deterministic provenance/inspector bypasses, see [`docs/KNOWN_BYPASSES.md`](KNOWN_BYPASSES.md).

---

## 1. Assets & Trust Boundaries

| Boundary | Enforcement Mechanism | Code |
|---|---|---|
| **Client -> Gateway (`HTTP`)** | Pure ASGI `_BearerAuthMiddleware` verifies SHA-256 constant-time `mcpgw_<id>_<secret>` API keys or OAuth 2.1 JWTs (`OAuthVerifier` with `alg` allowlist excluding `none`, signature verification, `exp`/`nbf`/`aud`/`iss`/`sub` required). Returns generic JSON-RPC `401` on failure. | [`src/mcpgw/identity/`](../src/mcpgw/identity/) |
| **Client -> Run Identity** | Gateway-issued HMAC-SHA256 run tokens (`POST /control/run-tokens`, verified against caller `identity.id`) establish **`strong`** binding; untrusted `X-MCPGW-Run-Id`/`_meta["mcpgw/run_id"]` gives **`medium`**; idle-window grouping gives **`weak`**. Policies enforce `when.min_binding` (`strong`/`medium`/`weak`). | [`src/mcpgw/identity/tokens.py`](../src/mcpgw/identity/tokens.py) |
| **Gateway -> Upstream (`Zero Passthrough`)** | `HttpUpstream._inject_brokered_headers` strips inbound `authorization`, `proxy-authorization`, `cookie`, and `x-mcpgw-run-token` before attaching only brokered headers decrypted from `CredentialStore`. `StdioUpstream` strips gateway KEK, run-token secret, and telemetry secrets from child environments. | [`src/mcpgw/edge/upstream.py`](../src/mcpgw/edge/upstream.py) |
| **At-Rest Secrets (`CredentialStore`)** | Upstream credentials are encrypted per entry with a fresh random 256-bit DEK under AES-256-GCM, and the DEK is wrapped by the KMS KEK (`EnvAesGcmKms` / `KmsProvider`). Plaintext secrets never reach SQLite/Postgres rows, logs, or telemetry. | [`src/mcpgw/creds/`](../src/mcpgw/creds/) |
| **Upstream Tool Definitions (`TOFU` / `Hold`)** | `inspect_definition` scans names, descriptions, and schemas for hidden prompt injections, invisible/bidi unicode, cross-tool exfil, and path traversal; `PinStore` canonicalizes definitions and quarantines drift or high-severity tools (`deny.pin_mismatch`). | [`src/mcpgw/pins/`](../src/mcpgw/pins/) |
| **Cross-Tool Taint & Sinks** | Labeled read outputs generate 12-char normalized shingles + high-entropy tokens stored as one-way truncated SHA-256 digests (`run_labels.fingerprints`); `evaluate_deep` + `check_flow` block exfiltration (`deny.trifecta`, `deny.direct_flow`) across HTTP/stdio calls and shared Redis replicas. | [`src/mcpgw/provenance/`](../src/mcpgw/provenance/) |
| **Evidence Log Integrity** | Append-only canonical JSON records linked via SHA-256 `prev_hash`/`record_hash` + periodic & shutdown Ed25519 signed `checkpoints`. Multi-replica Postgres appends serialize under advisory lock `70671001`. | [`src/mcpgw/evidence/`](../src/mcpgw/evidence/), [`src/mcpgw/storage/`](../src/mcpgw/storage/) |
| **Admin UI & REST API** | `/admin/` is strictly read-only, uses strict DOM construction (zero `innerHTML`/`eval`), serves per-request CSP nonces (`default-src 'none'`, `script-src 'nonce-...'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`. `/admin/api/*` enforces admin identity/group checks. | [`src/mcpgw/admin/`](../src/mcpgw/admin/) |

---

## 2. Explicit Threats Mitigated

1. **Tool Poisoning & Rugpulls (`T1`, `T2`):** Quarantined before invocation (`definition_severity_gte: high` or hash drift) until explicitly audited via `mcpgw pins diff` and `mcpgw pins approve`.
2. **Indirect Prompt Injection / Trifecta Exfiltration (`T3`):** Tainted tool outputs label the run and emit flow fingerprints so subsequent egress/write tools carrying matching substrings/base64/percent-encoded payloads trigger `deny.trifecta` or `deny.direct_flow` (`ask.flow`).
3. **Client Token Confusion & Upstream Credential Theft (`T4`):** Gateway terminates client JWTs/API keys and injects short-circuit brokered upstream headers; leaked stdio child processes or telemetry cannot read `MCPGW_KEK`, `MCPGW_RUN_TOKEN_SECRET`, or client tokens.
4. **Algorithm Confusion (`alg: none`, `HS256` on RS/Ed public keys):** `OAuthVerifier` validates an explicit asymmetric allowlist (`RS256`, `ES256`, `EdDSA` by default) and requires `sub`, `exp`, `aud` (and `iss` when configured).
5. **Runaway Agent Loops & Resource Exhaustion (`T5`):** Token buckets, `calls_per_run`, `calls_per_tool`, `loop_threshold`, single-probe `CircuitBreaker`, result truncation (`max_result_chars`), and tier-based fail-closed (`high`/`medium`) vs bounded degraded buffering (`low`).
6. **Evidence Tampering (`T6`):** Any modification, deletion, or reordering of sealed rows fails `mcpgw evidence verify --pubkey ...`.

---

## 3. Deployment Assumptions & Out-of-Scope Vectors

- **TLS & Network Edge:** Run `mcpgw` behind a TLS-terminating reverse proxy or service mesh in HTTP team deployments so Bearer JWTs, API keys, and run tokens are encrypted in transit.
- **KMS / Secret Custody:** `MCPGW_KEK` and `MCPGW_RUN_TOKEN_SECRET` must be provisioned via a secrets manager or orchestrator secret store rather than committed to YAML configs.
- **Process / OS Isolation:** `mcpgw` does not sandbox arbitrary local shell commands invoked directly inside a trusted upstream OS process beyond environment secret stripping and configured `cwd`.
- **Known Deterministic Detection Bounds:** Paraphrased exfiltration (`KB-01`), sub-8-char split fragmentation (`KB-02`), semantic timing channels (`KB-03`), and trailing post-checkpoint DB truncation (mitigated by streaming exports or tighter checkpoint intervals) remain explicitly documented in [`docs/KNOWN_BYPASSES.md`](KNOWN_BYPASSES.md).
