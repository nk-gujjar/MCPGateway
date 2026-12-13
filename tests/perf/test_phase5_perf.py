"""Phase 5 performance benchmark verification."""

from __future__ import annotations

import json

import pytest
from bench.phase5 import DEFAULT_OUTPUT, run_benchmark

pytestmark = pytest.mark.perf


def test_phase5_overhead_benchmark_recorded() -> None:
    results = run_benchmark(DEFAULT_OUTPUT)
    assert DEFAULT_OUTPUT.is_file()
    loaded = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    assert loaded["phase"] == 5
    assert loaded["budget_and_loop_eval"]["p95_ms"] < 2.0
    assert results["approval_roundtrip"]["p95_ms"] < 25.0
