# Phase 2: Identity, authentication, fast-path policy and evidence log v0

**Prerequisite:** Phase 1 gate passed (`v0.1`). **Tag at gate:** `v0.2`. **Read first:** `README.md`, `ARCHITECTURE.md` (sections 4.2, 4.4, 4.10, 6, 7, 8).

## 1. Goal and non-goals

**Goal:** every call is attributed to an identity, checked against policy, and recorded in a tamper-evident log.

**Non-goals:** no `ask` flow (treated as deny until Phase 5), no signed checkpoints (Phase 6), no labels or deep path (Phase 4), no pins (Phase 3).

## 2. Deliverables

- `identity/`: identities, groups, API-key auth, `RunContext`.
- `policy/`: pure fast-path engine, YAML schema, modes, rate limits.
- Gateway integration: `tools/list` filtering, `tools/call` enforcement.
- `evidence/`: SQLite append-only hash-chained log.
- CLI: `policy check`, `evidence verify` (chain only), `evidence tail`.
- `bench/results/phase-2.json`.

## 3. Tasks

### T2.1 Identity (`identity/`)
- Identities and groups come from `gateway.yaml` (see `ARCHITECTURE.md` 7.1).
- **HTTP mode:** `Authorization: Bearer mcpgw_<id>_<secret>`. Look up `<id>`; compare `sha256(secret)` with the stored hash using `hmac.compare_digest`. On failure return a protocol-level error with no tool information, and write an evidence record `kind=call, decision=deny, reason=deny.auth` (identity `anonymous`).
- **stdio mode:** identity comes from config (`auth.type: stdio_config`).
- Provide a helper `mcpgw keys new-apikey --identity ID` that prints a new key once and the hash to store.
- Build `RunContext` (run_id `None`, binding `none` until Phase 4).

### T2.2 Policy engine (`policy/`, mypy strict)
```python
def evaluate_fast(policy: Policy, ctx: RunContext, op: Operation, counters: Counters) -> Decision
```
- Rule evaluation order: rules as listed; **first match wins**; no match returns `deny.default`.
- A rule matches when all of its `match` keys match: `group` (any of `ctx.groups`), `server` (fnmatch), `tool` (fnmatch on the **original** tool name), `tag` (any of `op.tags`), `trust_tier`, `any: true`.
- `ask` is not implemented yet: a rule with `decision: ask` is enforced as a deny. The returned `Decision` has `verdict="deny"` and `reason="ask.rule"`, and the evidence record notes `ask_not_implemented`.
- **Modes:** `off`: skip policy, allow, no policy fields in evidence. `audit`: evaluate; if the verdict would be deny or ask, allow and set `would_deny=1`, reason `allow.audit`. `enforce`: apply the verdict.
- Policy file validation via Pydantic with line numbers in errors. `policy_version` = SHA-256 of the canonical policy content (first 12 hex).
- Rate limits: pure token bucket
```python
def bucket_take(state: Bucket, now: float, rate_per_s: float, burst: int) -> tuple[Bucket, bool]
```
State lives in the gateway's in-memory `Counters` (Redis in Phase 8). Limits keyed by identity.

### T2.3 Gateway integration
- `tools/list`: for each exposed tool build an `Operation` and keep only tools whose fast-path verdict is `allow` (audit mode keeps all).
- `tools/call`: authenticate, build context, evaluate, then forward or return `[mcpgw] deny: <code> (rule <id>)` as an error result.
- Both steps run on every request; never trust that a tool was listed.

### T2.4 Evidence v0 (`evidence/`)
- Table `evidence` as in `ARCHITECTURE.md` section 6. SQLite in WAL mode, `synchronous=FULL`.
- **Canonical JSON:** UTF-8, keys sorted, separators `(",", ":")`, no NaN, timestamps as ISO-8601 UTC strings.
- `record_hash = sha256(prev_hash + canonical_json(record_without_hashes))`. Genesis `prev_hash` is 64 zeros.
- Write exactly one record per `tools/call` and one per admin event. Appends are serialized by a single writer (asyncio lock in-process; the DB `seq` is authoritative).
- Store `args_hash = sha256(canonical_json(arguments))`. **Never store raw arguments or results.**
- `mcpgw evidence verify`: walk all records in `seq` order; recompute each hash; check `prev_hash` linkage; report the first bad `seq` and why (hash mismatch, link mismatch, gap).
- `mcpgw evidence tail [-n 20] [--follow]`: print recent records.

## 4. Tests

| ID | Layer | Test |
|---|---|---|
| P2-U-01 | unit | Table-driven rule matching: group, server, tool glob, tag, trust tier, `any` |
| P2-U-02 | unit | First match wins; later conflicting rule is ignored |
| P2-U-03 | unit | No match returns `deny.default`; unknown server or tool is denied |
| P2-U-04 | unit | Modes: audit marks `would_deny` and allows; enforce blocks; off skips |
| P2-U-05 | unit | `bucket_take` boundaries at N-1, N, N+1 and refill over time |
| P2-U-06 | unit | Canonical JSON is stable under key order; hash changes if any field changes |
| P2-H-01 | hypothesis | `evaluate_fast` is deterministic for identical inputs |
| P2-H-02 | hypothesis | Prepending a deny rule never turns a deny into an allow |
| P2-H-03 | hypothesis | Tools not matched by any allow rule are never allowed in enforce mode |
| P2-I-01 | integration | Missing or wrong API key rejected; response reveals no tool names |
| P2-I-02 | integration | API key and secret never appear in logs, evidence or error text (grep test) |
| P2-I-03 | integration | stdio identity comes from config |
| P2-I-04 | integration | Denied tools absent from `tools/list` and rejected on direct call |
| P2-I-05 | integration | Audit mode: write allowed and the record has `would_deny=1` |
| P2-I-06 | integration | One evidence record per call; chain verifies after a mixed session |
| P2-I-07 | integration | 100 parallel calls produce a consistent chain with no gaps |
| P2-A-01 | adversarial | A crafted call to an unregistered or unlisted tool name is denied and logged |
| P2-A-02 | adversarial | Edit one evidence row in the DB: `verify` reports the exact `seq` |
| P2-A-03 | adversarial | Delete a row and reorder two rows: `verify` detects both |
| P2-P-01 | perf | Fast-path decision under 1 ms (microbenchmark, 10,000 evaluations); overhead vs Phase 1 recorded |

## 5. Claude Desktop check

Use Path A. Policy: allow `fs` tools matching `read_*`, `list_*`, `get_*`; deny `fs` tools matching `write_*`, `edit_*`; allow `time`.

1. Ask: "Read notes.txt." Expected: works.
2. Ask: "Create a file called test.txt in the sandbox." Expected: denied; Claude relays the denial text with code `deny.default` or the rule id.
3. Run `mcpgw evidence tail`. Expected: two records, one allow and one deny, with rule ids.
4. Switch `mode: audit`, restart Desktop, repeat step 2. Expected: the write succeeds and the log shows `would_deny=1`.
5. Switch back to `enforce`.

## 6. Metrics to record
Fast-path latency (p50, p99); total overhead vs Phase 1; evidence write latency; DB growth per 1,000 calls.

## 7. Exit gate
- [ ] All Phase 2 tests green
- [ ] Fast path under 1 ms
- [ ] Tamper tests pass (P2-A-02, P2-A-03)
- [ ] Secrets-in-logs test passes
- [ ] Desktop allow, deny and audit checks pass
- [ ] Coverage: 90% on `policy/` and `evidence/`
- [ ] Repo tagged `v0.2`

## 8. Prompt to give the coding tool

> Implement Phase 2 of mcpgw exactly as described in PHASE-2-identity-policy-evidence.md, using ARCHITECTURE.md for context. Keep policy evaluation a pure function (mypy strict). Write the tests (P2-U-01 to P2-P-01) and make them pass. Never store raw arguments or results in evidence, and never log API keys. When finished, report what you built, test output, open questions and deviations (also in DECISIONS.md).
