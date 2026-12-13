"""Phase 6 performance benchmark assertions for signed checkpoints and telemetry."""

from __future__ import annotations

import json
import sys

import pytest
from bench.phase6 import DEFAULT_OUTPUT, bench_evidence_and_telemetry_overhead

pytestmark = pytest.mark.perf


def _coverage_active() -> bool:
    cov_mod = sys.modules.get("coverage")
    if cov_mod is None:
        return False
    cov_cls = getattr(cov_mod, "Coverage", None)
    return cov_cls is not None and cov_cls.current() is not None


def test_phase6_checkpoint_and_obs_overhead_within_budget() -> None:
    assert DEFAULT_OUTPUT.is_file(), "bench/results/phase-6.json missing; run `make bench-p6`"
    loaded = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    assert loaded["phase"] == 6
    recorded = loaded["evidence_and_obs"]
    assert recorded["iterations"] >= 500
    assert recorded["obs_and_checkpoint_p95_ms"] < 5.0
    assert recorded["verify_chain_ms"] < 500.0

    live = bench_evidence_and_telemetry_overhead(iterations=200, checkpoint_every_n=50)
    p95_budget = 10.0 if _coverage_active() else 5.0
    verify_budget = 500.0 if _coverage_active() else 250.0
    assert live["obs_and_checkpoint_p95_ms"] < p95_budget
    assert live["verify_chain_ms"] < verify_budget
