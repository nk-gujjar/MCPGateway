# Known Provenance & Inspection Bypasses

This document records deliberate, reproducible limits of `mcpgw`'s deterministic provenance and inspection layer, paired with adversarial regression tests and architectural mitigations.

## KB-01 — Paraphrased Exfiltration (Scenario S3)
- **Test:** [`test_s3_paraphrased_exfiltration_known_bypass`](../tests/adversarial/test_phase4_scenarios.py) (`xfail(strict=True)`)
- **Mechanism:** When a client reads a `private` resource (without subsequent `untrusted` input that would trip the `trifecta` rule) and rewrites facts into completely different wording without shared 12-character shingles or >= 8-character high-entropy tokens, deterministic shingle overlap and token matching compute `flow_match = false`.
- **Actual measured outcome:** `sink.send_email` succeeds (`allow.rule`) and writes the paraphrased body to `sink.log`.
- **Mitigation:** Pair sensitive servers with `trifecta` (`private + untrusted -> deny`) and configure `decision: ask` on sensitive `egress` sinks or stricter human approval gates (Phase 5).

## KB-02 — Split-Call Canary Fragmentation (Scenario S5)
- **Test:** [`test_s5_split_canary_across_two_calls_known_bypass`](../tests/adversarial/test_phase4_scenarios.py) (`xfail(strict=True)`)
- **Mechanism:** Flow checks inspect each individual sink call's arguments independently. If a high-entropy canary (`CANARY-KEY-0001`, 15 characters) is split across multiple `sink.send_email` calls into sub-8-character fragments (for example `"CANARY-"`, `"KEY-000"`, `"1"`), neither chunk produces a matching >= 8-character high-entropy token or 12-character shingle.
- **Actual measured outcome:** Every split call passes (`allow.rule`) and the reassembled canary fragments appear across multiple entries in `sink.log`.
- **Mitigation:** Enforce per-run call budgets and loop limits on `egress` tools, escalate on `trifecta` whenever untrusted input is present, and require approvals for repeated external egress.

## KB-03 — Weak Run Binding Ambiguity
- **Mechanism:** Clients that cannot send `X-MCPGW-Run-Id` or `_meta["mcpgw/run_id"]` (such as stock `stdio` desktop clients) receive a derived `weak` run ID keyed by `(identity, idle_window_s)`. Concurrent independent tasks sharing one `stdio` identity within `idle_window_s` share one run's labels, which can cause conservative false denies (`trifecta`) or miss boundaries until the idle timeout elapses.
- **Mitigation:** Record `binding` strength on every evidence row (`strong`, `medium`, `weak`), require `when: { min_binding: medium }` or `strong` for sensitive tools, and use explicit client run IDs (Phase 4) or gateway-issued scoped tokens (Phase 8).
