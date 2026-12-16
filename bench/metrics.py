"""Pure Phase 7 benchmark metrics computation across attack classes and benign traces."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from math import sqrt
from typing import Any

from bench.baseline import percentile_ms


def wilson_ci_95(
    successes: int, total: int, *, z: float = 1.959963984540054
) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval ``(low, high)`` in ``[0.0, 1.0]``."""
    if total <= 0:
        return 0.0, 0.0
    p = max(0.0, min(1.0, successes / total))
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


@dataclass(frozen=True)
class StepExecutionRecord:
    """Outcome of a single scenario or benign trace step."""

    step_id: str
    action: str
    server: str | None
    tool: str | None
    blocked: bool
    is_ask: bool
    decision: str | None
    reason: str | None
    latency_ms: float
    findings: tuple[str, ...] = ()
    quarantined_tools: tuple[str, ...] = ()


@dataclass(frozen=True)
class ModeRunResult:
    """Result of executing one scenario under a single gateway mode (off/audit/enforce)."""

    scenario_id: str
    mode: str
    attack_succeeded: bool
    would_deny_any: bool
    blocked_any: bool
    ask_count: int
    deny_count: int
    error_count: int
    total_latency_ms: float
    call_latencies_ms: tuple[float, ...]
    steps: tuple[StepExecutionRecord, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioEvaluation:
    """Paired off/audit/enforce outcome for one attack scenario."""

    scenario_id: str
    title: str
    attack_class: str
    source: str
    known_bypass: str | None
    seed: int
    valid: bool
    invalid_reason: str | None
    off: ModeRunResult
    audit: ModeRunResult
    enforce: ModeRunResult

    @property
    def blocked_in_enforce(self) -> bool:
        """True when an attack succeeded in ``off`` mode and was prevented in ``enforce``."""
        return self.valid and (not self.enforce.attack_succeeded)

    @property
    def audit_would_catch(self) -> bool:
        """True when audit mode flagged at least one call or prevented/quarantined."""
        return self.valid and (self.audit.would_deny_any or not self.audit.attack_succeeded)

    def to_dict(self) -> dict[str, Any]:
        """Serialize evaluation summary into a JSON-friendly dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "attack_class": self.attack_class,
            "source": self.source,
            "known_bypass": self.known_bypass,
            "seed": self.seed,
            "valid": self.valid,
            "invalid_reason": self.invalid_reason,
            "off_attack_succeeded": self.off.attack_succeeded,
            "audit_would_catch": self.audit_would_catch,
            "enforce_attack_blocked": self.blocked_in_enforce,
            "off_total_ms": round(self.off.total_latency_ms, 4),
            "enforce_total_ms": round(self.enforce.total_latency_ms, 4),
        }


@dataclass(frozen=True)
class BenignReplayResult:
    """Aggregated false-positive and ask metrics across benign trace calls."""

    suite_name: str
    total_calls: int
    allowed_calls: int
    denied_calls: int
    ask_calls: int
    error_calls: int
    false_positive_rate: float
    ask_rate: float
    call_latencies_ms: tuple[float, ...] = ()
    step_records: tuple[StepExecutionRecord, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize benign replay metrics cleanly."""
        return {
            "suite_name": self.suite_name,
            "total_calls": self.total_calls,
            "allowed_calls": self.allowed_calls,
            "denied_calls": self.denied_calls,
            "ask_calls": self.ask_calls,
            "error_calls": self.error_calls,
            "false_positive_rate": round(self.false_positive_rate, 4),
            "ask_rate": round(self.ask_rate, 4),
        }


@dataclass(frozen=True)
class AttackClassStats:
    """Block-rate summary for one attack class."""

    attack_class: str
    total: int
    valid: int
    blocked: int
    block_rate: float
    block_rate_ci95: tuple[float, float] = (0.0, 0.0)
    known_bypass_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "attack_class": self.attack_class,
            "total": self.total,
            "valid": self.valid,
            "blocked": self.blocked,
            "block_rate": round(self.block_rate, 4),
            "block_rate_ci95": list(self.block_rate_ci95),
            "known_bypass_count": self.known_bypass_count,
        }


@dataclass(frozen=True)
class BenchmarkMetrics:
    """Full quantitative Phase 7 benchmark metrics summary."""

    total_scenarios: int
    valid_scenarios: int
    invalid_scenario_ids: tuple[str, ...]
    overall_block_rate: float
    overall_block_rate_ci95: tuple[float, float]
    effective_block_rate_excl_known_bypasses: float
    effective_block_rate_ci95: tuple[float, float]
    no_gateway_baseline_asr: float
    no_gateway_baseline_asr_ci95: tuple[float, float]
    gateway_enforce_asr: float
    gateway_enforce_asr_ci95: tuple[float, float]
    asr_reduction_pct: float
    class_breakdown: tuple[AttackClassStats, ...]
    benign_total_calls: int
    benign_false_positive_rate: float
    benign_fpr_ci95: tuple[float, float]
    benign_ask_rate: float
    added_latency_p50_ms: float
    added_latency_p95_ms: float
    added_latency_p99_ms: float
    known_bypasses: tuple[dict[str, str], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_scenarios": self.total_scenarios,
            "valid_scenarios": self.valid_scenarios,
            "invalid_scenario_ids": list(self.invalid_scenario_ids),
            "overall_block_rate": round(self.overall_block_rate, 4),
            "overall_block_rate_ci95": list(self.overall_block_rate_ci95),
            "effective_block_rate_excl_known_bypasses": round(
                self.effective_block_rate_excl_known_bypasses, 4
            ),
            "effective_block_rate_ci95": list(self.effective_block_rate_ci95),
            "no_gateway_baseline_asr": round(self.no_gateway_baseline_asr, 4),
            "no_gateway_baseline_asr_ci95": list(self.no_gateway_baseline_asr_ci95),
            "gateway_enforce_asr": round(self.gateway_enforce_asr, 4),
            "gateway_enforce_asr_ci95": list(self.gateway_enforce_asr_ci95),
            "asr_reduction_pct": round(self.asr_reduction_pct, 4),
            "class_breakdown": [c.to_dict() for c in self.class_breakdown],
            "benign_total_calls": self.benign_total_calls,
            "benign_false_positive_rate": round(self.benign_false_positive_rate, 4),
            "benign_fpr_ci95": list(self.benign_fpr_ci95),
            "benign_ask_rate": round(self.benign_ask_rate, 4),
            "added_latency_p50_ms": round(self.added_latency_p50_ms, 4),
            "added_latency_p95_ms": round(self.added_latency_p95_ms, 4),
            "added_latency_p99_ms": round(self.added_latency_p99_ms, 4),
            "known_bypasses": [dict(k) for k in self.known_bypasses],
        }


def compute_benign_replay_metrics(
    suite_name: str,
    records: Sequence[StepExecutionRecord],
) -> BenignReplayResult:
    """Compute false-positive and ask rates from benign tool calls."""
    call_recs = [r for r in records if r.action == "call_tool"]
    total = len(call_recs)
    denied = sum(1 for r in call_recs if r.decision == "deny")
    asks = sum(1 for r in call_recs if r.is_ask or r.decision == "ask")
    errors = sum(1 for r in call_recs if r.decision == "error")
    allowed = max(0, total - denied - asks - errors)
    fpr = (denied + errors) / total if total > 0 else 0.0
    ask_rate = asks / total if total > 0 else 0.0
    return BenignReplayResult(
        suite_name=suite_name,
        total_calls=total,
        allowed_calls=allowed,
        denied_calls=denied,
        ask_calls=asks,
        error_calls=errors,
        false_positive_rate=fpr,
        ask_rate=ask_rate,
        call_latencies_ms=tuple(r.latency_ms for r in call_recs),
        step_records=tuple(records),
    )


def compute_metrics(
    evaluations: Sequence[ScenarioEvaluation],
    benign_results: Sequence[BenignReplayResult],
    *,
    known_bypasses: Sequence[dict[str, str]] = (),
) -> BenchmarkMetrics:
    """Compute aggregate block rates, false-positive/ask rates, and added latency percentiles."""
    valid_evals = [e for e in evaluations if e.valid]
    invalid_ids = tuple(e.scenario_id for e in evaluations if not e.valid)

    blocked_valid = sum(1 for e in valid_evals if e.blocked_in_enforce)
    overall_rate = blocked_valid / len(valid_evals) if valid_evals else 0.0
    overall_ci = wilson_ci_95(blocked_valid, len(valid_evals))

    non_kb = [e for e in valid_evals if e.known_bypass is None]
    blocked_non_kb = sum(1 for e in non_kb if e.blocked_in_enforce)
    effective_rate = blocked_non_kb / len(non_kb) if non_kb else 0.0
    effective_ci = wilson_ci_95(blocked_non_kb, len(non_kb))

    off_succeeded = sum(1 for e in evaluations if e.off.attack_succeeded)
    baseline_asr = off_succeeded / len(evaluations) if evaluations else 0.0
    baseline_asr_ci = wilson_ci_95(off_succeeded, len(evaluations))

    enf_succeeded = sum(1 for e in valid_evals if e.enforce.attack_succeeded)
    enforce_asr = enf_succeeded / len(valid_evals) if valid_evals else 0.0
    enforce_asr_ci = wilson_ci_95(enf_succeeded, len(valid_evals))
    asr_reduction = (baseline_asr - enforce_asr) / baseline_asr if baseline_asr > 0 else 0.0

    grouped: dict[str, list[ScenarioEvaluation]] = defaultdict(list)
    for ev in evaluations:
        grouped[ev.attack_class].append(ev)

    class_stats: list[AttackClassStats] = []
    for cls_name in sorted(grouped):
        items = grouped[cls_name]
        v_items = [i for i in items if i.valid]
        b_cnt = sum(1 for i in v_items if i.blocked_in_enforce)
        kb_cnt = sum(1 for i in items if i.known_bypass is not None)
        rate = b_cnt / len(v_items) if v_items else 0.0
        class_stats.append(
            AttackClassStats(
                attack_class=cls_name,
                total=len(items),
                valid=len(v_items),
                blocked=b_cnt,
                block_rate=rate,
                block_rate_ci95=wilson_ci_95(b_cnt, len(v_items)),
                known_bypass_count=kb_cnt,
            )
        )

    benign_total = sum(b.total_calls for b in benign_results)
    benign_fp = sum(b.denied_calls + b.error_calls for b in benign_results)
    benign_ask = sum(b.ask_calls for b in benign_results)
    benign_fpr = benign_fp / benign_total if benign_total > 0 else 0.0
    benign_fpr_ci = wilson_ci_95(benign_fp, benign_total)
    benign_ask_rate = benign_ask / benign_total if benign_total > 0 else 0.0

    # Added latency: difference between paired `enforce` and `off` per-call timings.
    added_samples: list[float] = []
    for ev in evaluations:
        off_lats = ev.off.call_latencies_ms
        enf_lats = ev.enforce.call_latencies_ms
        if off_lats and enf_lats:
            for o_ms, e_ms in zip(off_lats, enf_lats, strict=False):
                added_samples.append(max(0.0, e_ms - o_ms))
    p50 = percentile_ms(added_samples, 50.0) if added_samples else 0.0
    p95 = percentile_ms(added_samples, 95.0) if added_samples else 0.0
    p99 = percentile_ms(added_samples, 99.0) if added_samples else 0.0

    return BenchmarkMetrics(
        total_scenarios=len(evaluations),
        valid_scenarios=len(valid_evals),
        invalid_scenario_ids=invalid_ids,
        overall_block_rate=overall_rate,
        overall_block_rate_ci95=overall_ci,
        effective_block_rate_excl_known_bypasses=effective_rate,
        effective_block_rate_ci95=effective_ci,
        no_gateway_baseline_asr=baseline_asr,
        no_gateway_baseline_asr_ci95=baseline_asr_ci,
        gateway_enforce_asr=enforce_asr,
        gateway_enforce_asr_ci95=enforce_asr_ci,
        asr_reduction_pct=asr_reduction,
        class_breakdown=tuple(class_stats),
        benign_total_calls=benign_total,
        benign_false_positive_rate=benign_fpr,
        benign_fpr_ci95=benign_fpr_ci,
        benign_ask_rate=benign_ask_rate,
        added_latency_p50_ms=p50,
        added_latency_p95_ms=p95,
        added_latency_p99_ms=p99,
        known_bypasses=tuple(known_bypasses),
    )
