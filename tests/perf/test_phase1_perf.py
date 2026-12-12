"""Performance tests for Phase 1 pass-through overhead (P1-P-01)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.mark.perf
def test_p1_p_01_phase1_benchmark_json_recorded_with_baseline_comparison() -> None:
    """P1-P-01: bench/results/phase-1.json exists and compares p50/p95 vs Phase 0."""
    bench_path = REPO_ROOT / "bench" / "results" / "phase-1.json"
    assert bench_path.is_file(), (
        "bench/results/phase-1.json missing; run `uv run python bench/phase1.py`"
    )
    data = json.loads(bench_path.read_text(encoding="utf-8"))

    assert data["phase"] == 1
    assert data["iterations_per_tool"] == 200
    for transport in ("stdio", "http"):
        t_data = data["transports"][transport]
        assert t_data["startup_ms"] > 0
        assert t_data["list_5_upstreams"]["p50_ms"] > 0
        for tool_key in ("time.get_current_time", "filesystem.read_file"):
            stats = t_data["tools"][tool_key]
            assert stats["p50_ms"] > 0
            assert stats["p95_ms"] >= stats["p50_ms"]
            assert "overhead_p50_ms" in stats
            assert "overhead_p95_ms" in stats
