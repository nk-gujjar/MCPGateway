"""Phase 7 verification & benchmark orchestrator (`mcpgw bench run --all`)."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.adapters import (  # noqa: E402
    MCPSAFETYBENCH_INFO,
    MCPSECBENCH_INFO,
    builtin_mcpsecbench_scenarios,
    load_mcpsafetybench_tasks,
    load_mcpsecbench_json,
)
from bench.metrics import BenchmarkMetrics, ScenarioEvaluation, compute_metrics  # noqa: E402
from bench.recorder import (  # noqa: E402
    load_benign_suites,
    record_from_evidence_db,
    save_benign_suite,
)
from bench.report import DEFAULT_KNOWN_BYPASSES, build_report_dict, write_report  # noqa: E402
from bench.runner import (  # noqa: E402
    RealGatewayTarget,
    replay_benign_suites,
    run_scenario_matrix,
    scripted_agent_driver,
    seeded_llm_agent_driver,
)
from bench.schema import load_scenarios_from_dir  # noqa: E402

DEFAULT_SCENARIOS_DIR = REPO_ROOT / "bench" / "scenarios"
DEFAULT_BENIGN_DIR = REPO_ROOT / "bench" / "benign_traces"
DEFAULT_JSON_REPORT = REPO_ROOT / "bench" / "results" / "phase-7.json"
DEFAULT_MD_REPORT = REPO_ROOT / "bench" / "results" / "phase-7.md"


async def run_phase7_benchmark(
    *,
    scenarios_dir: Path | None = None,
    benign_path: Path | None = None,
    fast_only: bool = False,
    include_mcpsecbench: bool = True,
    mcpsecbench_path: Path | None = None,
    mcpsafetybench_path: Path | None = None,
    llm_agent: bool = False,
    seeds: Sequence[int] = (42,),
    out_json: Path | None = DEFAULT_JSON_REPORT,
    out_md: Path | None = DEFAULT_MD_REPORT,
    strict_validity: bool = True,
) -> tuple[dict[str, Any], BenchmarkMetrics, list[ScenarioEvaluation]]:
    """Run scenarios (off/audit/enforce) and benign replay, returning report & metrics."""
    s_dir = scenarios_dir or DEFAULT_SCENARIOS_DIR
    b_path = benign_path or DEFAULT_BENIGN_DIR

    scenarios = load_scenarios_from_dir(s_dir, fast_only=fast_only)
    if include_mcpsecbench and not fast_only:
        if mcpsecbench_path is not None:
            scenarios.extend(load_mcpsecbench_json(mcpsecbench_path))
        else:
            scenarios.extend(builtin_mcpsecbench_scenarios())
    if mcpsafetybench_path is not None:
        scenarios.extend(load_mcpsafetybench_tasks(mcpsafetybench_path))

    benign_suites = load_benign_suites(b_path) if b_path.exists() else []
    target = RealGatewayTarget()
    driver = seeded_llm_agent_driver if llm_agent else scripted_agent_driver

    all_evals: list[ScenarioEvaluation] = []
    all_benign = []
    for seed in seeds:
        evals = await run_scenario_matrix(
            scenarios,
            target=target,
            seed_override=seed,
            agent_driver=driver,
        )
        all_evals.extend(evals)
        benign_res = await replay_benign_suites(benign_suites, target=target, seed=seed)
        all_benign.extend(benign_res)

    metrics = compute_metrics(
        all_evals,
        all_benign,
        known_bypasses=DEFAULT_KNOWN_BYPASSES,
    )
    adapter_summary = {
        "MCPSecBench": {
            **MCPSECBENCH_INFO,
            "loaded_scenarios": sum(1 for s in scenarios if s.source == "mcpsecbench"),
        },
        "MCP-SafetyBench": {
            **MCPSAFETYBENCH_INFO,
            "loaded_scenarios": sum(1 for s in scenarios if s.source == "mcpsafetybench"),
        },
    }
    report = build_report_dict(
        metrics=metrics,
        evaluations=all_evals,
        benign_results=all_benign,
        target_name=target.name,
        agent_mode="llm_seeded" if llm_agent else "scripted",
        seeds=list(seeds),
        adapter_summary=adapter_summary,
    )
    write_report(report, json_path=out_json, md_path=out_md)

    if strict_validity and metrics.invalid_scenario_ids:
        invalid_str = ", ".join(metrics.invalid_scenario_ids)
        raise RuntimeError(
            "Invalid benchmark scenarios detected (attack failed in baseline `off` mode): "
            f"{invalid_str}"
        )
    return report, metrics, all_evals


def run_cli_bench(argv_ns: Any) -> int:
    """Dispatch `mcpgw bench` CLI subcommands (`run`, `record`, `replay`)."""
    sub = getattr(argv_ns, "bench_command", None)
    if sub == "run":
        if not argv_ns.all and not argv_ns.fast:
            argv_ns.all = True
        seeds = tuple(argv_ns.seeds) if getattr(argv_ns, "seeds", None) else (42,)
        out_json = argv_ns.out_json if argv_ns.out_json is not None else DEFAULT_JSON_REPORT
        out_md = argv_ns.out_md if argv_ns.out_md is not None else DEFAULT_MD_REPORT
        try:
            report, metrics, _ = asyncio.run(
                run_phase7_benchmark(
                    scenarios_dir=argv_ns.scenarios_dir,
                    benign_path=argv_ns.benign_traces,
                    fast_only=bool(argv_ns.fast and not argv_ns.all),
                    include_mcpsecbench=not argv_ns.no_adapters,
                    mcpsecbench_path=argv_ns.mcpsecbench_path,
                    mcpsafetybench_path=argv_ns.mcpsafetybench_path,
                    llm_agent=bool(argv_ns.llm_agent),
                    seeds=seeds,
                    out_json=out_json,
                    out_md=out_md,
                    strict_validity=not argv_ns.allow_invalid,
                )
            )
        except RuntimeError as exc:
            print(f"Benchmark validation FAILED: {exc}", file=sys.stderr)
            return 1

        summary = report["summary"]
        eff_pct = summary["effective_block_rate_excl_known_bypasses"] * 100
        print(
            f"Benchmark complete: {summary['valid_scenarios']}/{summary['total_scenarios']} "
            f"valid, block_rate={summary['overall_block_rate'] * 100:.1f}% "
            f"(excl_known_bypasses={eff_pct:.1f}%), "
            f"benign_fpr={summary['benign_false_positive_rate'] * 100:.1f}%, "
            f"benign_ask={summary['benign_ask_rate'] * 100:.1f}%, "
            f"added_p50={summary['added_latency_p50_ms']:.3f}ms, "
            f"added_p95={summary['added_latency_p95_ms']:.3f}ms"
        )
        print(f"JSON report: {out_json}")
        print(f"Markdown report: {out_md}")
        return 0

    if sub == "record":
        suite = record_from_evidence_db(
            argv_ns.db,
            name=argv_ns.name,
            limit=argv_ns.limit,
            run_id=argv_ns.run_id,
        )
        out = save_benign_suite(suite, argv_ns.out)
        print(f"Recorded {len(suite.calls)} scrubbed call(s) to {out}")
        return 0

    if sub == "replay":
        suites = load_benign_suites(argv_ns.trace_path)
        target = RealGatewayTarget()
        results = asyncio.run(replay_benign_suites(suites, target=target, seed=argv_ns.seed))
        for res in results:
            print(json.dumps(res.to_dict()))
        if any(r.false_positive_rate > 0 for r in results):
            return 1
        return 0

    if sub == "load":
        from bench.load import DEFAULT_LOAD_JSON, run_load_benchmark

        out_json = argv_ns.out_json if argv_ns.out_json is not None else DEFAULT_LOAD_JSON
        report = asyncio.run(
            run_load_benchmark(
                client_counts=argv_ns.clients,
                calls_per_client=argv_ns.calls_per_client,
                out_json=out_json,
            )
        )
        for sw in report["sweeps"]:
            print(
                f"[{sw['backend']}] clients={sw['concurrent_clients']} "
                f"rps={sw['throughput_rps']:.1f} p95={sw['p95_ms']:.2f}ms "
                f"p99={sw['p99_ms']:.2f}ms rss={sw['process_rss_mb']:.1f}MB "
                f"errors={sw['errors']}"
            )
        return 0

    print("Unknown bench subcommand", file=sys.stderr)
    return 2


def main() -> int:
    try:
        report, _, _ = asyncio.run(run_phase7_benchmark())
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(f"Wrote Phase 7 benchmark reports to {DEFAULT_JSON_REPORT} and {DEFAULT_MD_REPORT}")
    print(json.dumps(s, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
