"""Phase 5 benchmark: budget/loop policy overhead, approval store latency, and redaction cost."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.baseline import percentile_ms  # noqa: E402
from mcpgw.approvals import ApprovalStore, redact_args_preview  # noqa: E402
from mcpgw.identity import build_run_context  # noqa: E402
from mcpgw.policy import Counters, Operation, consume_limits, evaluate_fast, parse_policy_text  # noqa: E402

DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-5.json"


def bench_budget_and_loop(iterations: int = 5000) -> dict[str, Any]:
    """Measure evaluate_fast + consume_limits overhead with budget and loop rules enabled."""
    policy = parse_policy_text(
        """
version: 1
rules:
  - id: allow-eng
    match: { group: engineers }
    decision: allow
limits:
  - id: budgets
    match: { group: engineers }
    calls_per_minute: 100000
    calls_per_run: 100000
    calls_per_tool: 100000
    loop_window_s: 60.0
    loop_threshold: 100000
"""
    )
    ctx = build_run_context(
        "dev", groups=frozenset({"engineers"}), run_id="r-bench", binding="weak"
    )
    counters = Counters()
    samples_ms: list[float] = []
    for idx in range(iterations):
        op = Operation("tools/call", "fs", "read_file", args_hash=f"h{idx % 50}")
        t0 = time.perf_counter()
        dec = evaluate_fast(policy, ctx, op, counters, now=float(idx))
        counters = consume_limits(policy, ctx, op, counters, now=float(idx))
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        if dec.verdict != "allow":
            raise RuntimeError(f"Unexpected verdict: {dec}")

    return {
        "iterations": iterations,
        "p50_ms": percentile_ms(samples_ms, 50.0),
        "p95_ms": percentile_ms(samples_ms, 95.0),
    }


def bench_approval_roundtrip(iterations: int = 200) -> dict[str, Any]:
    """Measure redact_args_preview + SQLite check_or_create + approve + consume latency."""
    samples_ms: list[float] = []
    with tempfile.TemporaryDirectory(prefix="mcpgw-p5-bench-") as tmp_dir:
        store = ApprovalStore(Path(tmp_dir) / "apr.db")
        try:
            for idx in range(iterations):
                t0 = time.perf_counter()
                preview = redact_args_preview(
                    {"path": f"/tmp/{idx}", "token": "sk-proj-1234567890abcdef"}
                )
                _, rec = store.check_or_create_sync(
                    identity="dev",
                    run_id="r1",
                    server="fs",
                    tool="delete_file",
                    args_hash=f"h{idx}",
                    args_preview=preview,
                    labels=None,
                    rule_id="ask-del",
                )
                store.approve(rec.id, scope="call")
                status, _ = store.check_or_create_sync(
                    identity="dev",
                    run_id="r1",
                    server="fs",
                    tool="delete_file",
                    args_hash=f"h{idx}",
                    args_preview=preview,
                    labels=None,
                    rule_id="ask-del",
                )
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
                if status != "approved":
                    raise RuntimeError(f"Expected approved retry, got {status}")
        finally:
            store.close()
    return {
        "iterations": iterations,
        "p50_ms": percentile_ms(samples_ms, 50.0),
        "p95_ms": percentile_ms(samples_ms, 95.0),
    }


def run_benchmark(output_path: Path = DEFAULT_OUTPUT) -> dict[str, Any]:
    """Execute Phase 5 overhead microbenchmarks and write bench/results/phase-5.json."""
    results: dict[str, Any] = {
        "phase": 5,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
        },
        "budget_and_loop_eval": bench_budget_and_loop(),
        "approval_roundtrip": bench_approval_roundtrip(),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def main() -> None:
    """CLI entrypoint for Phase 5 benchmark."""
    print(json.dumps(run_benchmark(), indent=2))


if __name__ == "__main__":
    main()
