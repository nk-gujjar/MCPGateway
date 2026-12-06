# mcpgw build pack

A verifiable MCP gateway, built in nine gated phases. Each file is self-contained so you can hand it to a coding tool.

## Files

| File | Purpose |
|---|---|
| `ARCHITECTURE.md` | The full design: components, interfaces, data model, config schemas, reason codes, threat model |
| `PHASE-0-scaffold-and-test-fleet.md` | Repo, tooling, test servers (benign and adversarial), harness, baseline |
| `PHASE-1-passthrough-aggregation.md` | One endpoint for many servers; stdio and HTTP; Claude Desktop connection |
| `PHASE-2-identity-policy-evidence.md` | Auth, fast-path policy, hash-chained evidence log |
| `PHASE-3-pinning-quarantine.md` | Tool definition pinning, quarantine, definition inspector |
| `PHASE-4-provenance-inspectors.md` | Run context, labels, flow checks, argument and result inspectors |
| `PHASE-5-approvals-resilience.md` | Approvals, budgets, circuit breakers, failure modes |
| `PHASE-6-signed-evidence-observability.md` | Signed checkpoints, offline verifier, OpenTelemetry, Langfuse |
| `PHASE-7-benchmark-harness.md` | Reproducible benchmark and report |
| `PHASE-8-team-mode-hardening.md` | Run tokens, OAuth, credential broker, Postgres/Redis, Docker, importer |

## How to use

1. Give the coding tool `ARCHITECTURE.md` plus **one** phase file at a time.
2. Tell it to write tests first or alongside, and to report test output at the end.
3. Run the phase's exit gate yourself. Fix failures before starting the next phase.
4. Tag the repo at each gate (`v0.0` ... `v0.8`, then `v1.0`).
5. Keep `DECISIONS.md` (choices the spec did not cover) and `CHANGELOG.md` up to date.

## Rules that apply to every phase

- Policy, provenance, inspection and hashing code are **pure functions** with no I/O.
- Every decision is `allow`, `deny` or `ask`, with a reason code and rule id (see `ARCHITECTURE.md` section 8).
- Never log secrets or raw tokens. Never forward client tokens upstream.
- Unregistered tools are denied by default.
- In stdio mode, stdout carries protocol messages only. Logs go to stderr.
- A phase is done only when: all tests are green, `ruff` and `mypy` are clean, coverage targets are met (85% overall, 90% on policy, provenance and evidence modules), the benchmark JSON is saved and compared with the previous phase, all earlier Claude Desktop checks still pass, and the evidence chain verifies.

## Test layers

1. **Unit:** pure functions; hypothesis property tests.
2. **Integration:** scripted MCP client against the gateway against real fleet servers (separate processes).
3. **Adversarial:** attack scenarios using the adversarial fleet; assert on `sink.log`.
4. **Claude Desktop smoke:** manual checklist per phase. Model behavior varies, so these are smoke tests, not the source of truth.
5. **Performance:** gateway overhead vs the direct-call baseline (p50, p95) saved to `bench/results/phase-N.json`. A regression above 20% needs a written justification.

## Things to verify during the build

1. Whether `mcp-remote` can pass a custom header from Claude Desktop.
2. What the installed MCP SDK supports from the 2026-07-28 spec.
3. How Claude Desktop handles `list_changed` notifications and tool errors.
4. Tool-name limits as Desktop enforces them (64 characters, letters, digits, `_`, `-`).
5. Whether elicitation or pending states can replace the Phase 5 retry flow.
6. Licenses and feasibility of public attack benchmark adapters (Phase 7).
7. Competing gateways' features (agentgateway, ContextForge) before Phases 4, 7 and 8.

Effort guess for one developer using coding tools: 8 to 12 weeks part-time. Adjust after Phase 1.
