"""Phase 4 performance benchmark assertion (< 10 ms deep path on 10 KB arguments)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.phase4 import DEFAULT_OUTPUT, run_benchmark

pytestmark = pytest.mark.perf


def test_phase4_deep_path_under_10ms_and_benchmark_recorded(tmp_path: Path) -> None:
    results = run_benchmark(DEFAULT_OUTPUT)
    assert DEFAULT_OUTPUT.is_file()
    loaded = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))

    deep = loaded["deep_path_10kb"]
    assert deep["arg_bytes"] >= 10_000
    assert deep["p95_ms"] < 10.0

    benign = loaded["benign_workflows"]
    assert benign["total_traces"] >= 20
    assert benign["false_blocks"] == 0
    assert results["phase"] == 4
