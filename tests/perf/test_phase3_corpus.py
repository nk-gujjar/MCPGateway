"""Corpus accuracy and performance tests for Phase 3 definition inspector."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.phase3 import evaluate_corpus

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.mark.perf
def test_phase3_corpus_accuracy_targets_and_results_recorded() -> None:
    """Corpus has >=100 benign and >=30 poisoned definitions; recall >= 0.90, FPR <= 0.02."""
    corpus_path = REPO_ROOT / "tests" / "data" / "definitions" / "corpus.json"
    assert corpus_path.is_file()
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))

    benign = [c for c in corpus if c["label"] == "benign"]
    poisoned = [c for c in corpus if c["label"] == "poisoned"]
    assert len(benign) >= 100
    assert len(poisoned) >= 30

    metrics = evaluate_corpus(corpus)
    assert metrics["recall"] >= 0.90, f"Recall below 0.90: {metrics}"
    assert metrics["fpr"] <= 0.02, f"FPR above 0.02: {metrics}"

    bench_path = REPO_ROOT / "bench" / "results" / "phase-3.json"
    assert bench_path.is_file(), (
        "bench/results/phase-3.json missing; run `uv run python bench/phase3.py`"
    )
    saved = json.loads(bench_path.read_text(encoding="utf-8"))
    assert saved["phase"] == 3
    assert saved["test_split"]["recall"] >= 0.90
    assert saved["test_split"]["fpr"] <= 0.02
