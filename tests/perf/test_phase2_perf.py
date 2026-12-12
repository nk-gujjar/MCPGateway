"""Performance tests for Phase 2 fast-path evaluation and gateway overhead (P2-P-01)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.phase2 import bench_fast_path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.mark.perf
def test_p2_p_01_fast_path_under_1ms_and_benchmark_json_saved() -> None:
    """P2-P-01: 10,000 fast-path evaluations average/p99 < 1 ms and phase-2.json exists."""
    live = bench_fast_path(10_000)
    assert live["p50_ms"] < 1.0
    assert live["p99_ms"] < 1.0

    bench_path = REPO_ROOT / "bench" / "results" / "phase-2.json"
    assert bench_path.is_file(), (
        "bench/results/phase-2.json missing; run `uv run python bench/phase2.py`"
    )
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    assert data["phase"] == 2
    assert data["fast_path_eval"]["p99_ms"] < 1.0
    assert data["evidence_write"]["records"] == 1000
    for transport in ("stdio", "http"):
        tools = data["transports"][transport]["tools"]
        for key in ("time.get_current_time", "filesystem.read_file"):
            assert "delta_vs_phase1_p50_ms" in tools[key]
            assert "delta_vs_phase1_p95_ms" in tools[key]
