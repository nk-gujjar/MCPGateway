"""Phase 7 benchmark regression test confirming published phase-7.json & metrics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.phase7 import DEFAULT_JSON_REPORT, DEFAULT_MD_REPORT, run_phase7_benchmark

pytestmark = pytest.mark.perf


@pytest.mark.asyncio
async def test_phase7_report_published_and_reproducible(tmp_path: Path) -> None:
    assert DEFAULT_JSON_REPORT.is_file(), "bench/results/phase-7.json missing; run `make bench-p7`"
    assert DEFAULT_MD_REPORT.is_file(), "bench/results/phase-7.md missing; run `make bench-p7`"
    recorded = json.loads(DEFAULT_JSON_REPORT.read_text(encoding="utf-8"))
    assert recorded["phase"] == 7
    summary = recorded["summary"]
    assert summary["valid_scenarios"] == summary["total_scenarios"] >= 15
    assert summary["effective_block_rate_excl_known_bypasses"] == 1.0
    assert summary["benign_false_positive_rate"] == 0.0
    assert len(summary["known_bypasses"]) >= 3

    _, live_metrics, _ = await run_phase7_benchmark(
        fast_only=True,
        include_mcpsecbench=False,
        out_json=tmp_path / "p7.json",
        out_md=tmp_path / "p7.md",
    )
    assert live_metrics.valid_scenarios == live_metrics.total_scenarios == 11
    assert live_metrics.effective_block_rate_excl_known_bypasses == 1.0
    assert live_metrics.benign_false_positive_rate == 0.0
