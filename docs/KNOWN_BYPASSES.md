# Known Provenance & Inspection Bypasses

This document records deliberate, reproducible bounds of `mcpgw`'s deterministic provenance and inspection layer, paired with regression tests, optional mitigations, and operational guidance.

---

## KB-01 — Paraphrased Exfiltration (Scenario S3)
- **Test:** [`test_s3_paraphrased_exfiltration_known_bypass`](../tests/adversarial/test_phase4_scenarios.py) (`xfail(strict=True)` under deterministic-only defaults)
- **Mechanism:** When a client reads a `private` resource (without an `untrusted` label that would trip `trifecta`) and rewrites facts into completely different wording without shared 12-character shingles or >= 8-character high-entropy tokens, deterministic shingle overlap computes `flow_match = false`.
- **Concrete Mitigation (Optional Async Semantic / LLM Judge Tier):**
  - Enable `inspection.semantic_judge_enabled: true` (off by default so the deterministic core stays sub-millisecond and zero-network).
  - Supports either an OpenAI-compatible LLM judge (`inspection.semantic_judge_endpoint`) or the zero-network `LocalConceptSemanticJudge` fallback, escalating paraphrased private-to-egress flows to `ask.semantic_judge` or `deny.semantic_judge`.
  - Pair sensitive servers with `trifecta` (`private + untrusted -> deny`) and `decision: ask` on external sinks.

## KB-02 — Split-Call Canary Fragmentation (Scenario S5) — Mitigated by Default
- **Tests:** [`test_s5_split_canary_caught_by_fragment_buffer`](../tests/adversarial/test_phase4_scenarios.py) (passes) & [`test_s5_split_canary_without_fragment_buffer_bypass`](../tests/adversarial/test_phase4_scenarios.py) (`xfail(strict=True)` when disabled)
- **Mechanism (when disabled):** Flow checks inspecting a single sink call independently miss high-entropy tokens split into `<8`-character chunks across consecutive calls.
- **Concrete Mitigation (Enabled by Default):**
  - `runs.fragment_buffer_enabled: true` (`fragment_buffer_calls: 8`, `fragment_buffer_chars: 4096`) maintains a rolling per-run buffer of bounded egress argument leaf fields in SQLite (`run_fragments`), PostgreSQL, and Redis (`mcpgw:run_frags:<run_id>`).
  - `check_fragmented_flow` reassembles same-field and cross-field fragments across consecutive egress calls and matches reconstructed tokens/shingles against `run_fingerprints`.
  - **Remaining bound:** Fragments split across distinct `run_id`s or separated by more than `fragment_buffer_calls` calls require `trifecta` or per-run egress budgets (`calls_per_tool` / `loop_threshold`).

## KB-03 — Weak Run Binding Ambiguity in Shared Sessions
- **Mechanism:** Clients that cannot send `X-MCPGW-Run-Id` or `_meta["mcpgw/run_id"]` (such as stock `stdio` desktop clients) receive a derived `weak` run ID keyed by `(identity, idle_window_s)`. Concurrent tasks sharing one `stdio` identity within `idle_window_s` share one run's labels, causing conservative false denies (`trifecta`) or blurred task boundaries.
- **Recommended Setup for Claude Desktop Users:**
  1. **Use `config/gateway.desktop.yaml` with `runs.idle_window_s: 300`** (or tighter) for single-chat interactive desktop sessions so old `untrusted` labels expire cleanly between tasks.
  2. **Isolate high-risk workspaces by profile/config:** Run separate `mcpgw` entries per workspace or trust domain with distinct `identities` (e.g. `desktop-dev` vs `desktop-prod`) and require `when: { min_binding: medium }` or `strong` before `execute`/`destructive` tools.
  3. **Use Path B (HTTP + `mcp-remote` + `POST /control/run-tokens`)** when running multiple concurrent automated agents or scripted tasks from one machine so every task receives an isolated `strong` run token (`X-MCPGW-Run-Token`).

## Tail Truncation After Last Evidence Checkpoint — Mitigated via External Anchors
- **Mechanism (without anchors):** Deleting all trailing rows created *after* the latest local signed checkpoint leaves an internally valid prefix chain in SQLite/Postgres.
- **Concrete Mitigation:** Configure `evidence.checkpoint_anchors` (`file`, `webhook`, or `s3_object_lock`). Every signed checkpoint is pushed externally with fsync/HMAC/WORM retention, and `mcpgw evidence verify --pubkey ... --anchor ...` flags any DB truncation below the latest anchored `seq_to`.
