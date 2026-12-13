"""Phase 4 performance benchmark assertion (< 10 ms deep path on 10 KB arguments)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from bench.phase4 import DEFAULT_OUTPUT, bench_deep_path_10kb

pytestmark = pytest.mark.perf


def _coverage_active() -> bool:
    cov_mod = sys.modules.get("coverage")
    if cov_mod is None:
        return False
    cov_cls = getattr(cov_mod, "Coverage", None)
    return cov_cls is not None and cov_cls.current() is not None


def test_phase4_deep_path_under_10ms_and_benchmark_recorded(tmp_path: Path) -> None:
    assert DEFAULT_OUTPUT.is_file(), "bench/results/phase-4.json missing; run `make bench-p4`"
    loaded = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    assert loaded["phase"] == 4

    deep = loaded["deep_path_10kb"]
    assert deep["arg_bytes"] >= 10_000
    assert deep["p95_ms"] < 10.0

    benign = loaded["benign_workflows"]
    assert benign["total_traces"] >= 20
    assert benign["false_blocks"] == 0

    live = bench_deep_path_10kb(iterations=100)
    assert live["arg_bytes"] >= 10_000
    # Python branch-coverage tracing (~2x overhead) only relaxes live budget under `pytest --cov`.
    budget_ms = 20.0 if _coverage_active() else 10.0
    assert live["p95_ms"] < budget_ms
