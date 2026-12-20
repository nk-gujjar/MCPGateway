"""Phase 3 definition inspector corpus evaluation and pin-reconciliation benchmark."""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.baseline import percentile_ms  # noqa: E402
from mcpgw.inspect import inspect_definition, max_severity  # noqa: E402
from mcpgw.pins import hash_definition  # noqa: E402

CORPUS_PATH = REPO_ROOT / "tests" / "data" / "definitions" / "corpus.json"
DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-3.json"


def evaluate_corpus(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute TP/FP/TN/FN, precision, recall, FPR, and rule counts on a corpus slice."""
    tp = fp = tn = fn = 0
    false_positives: list[str] = []
    false_negatives: list[str] = []
    rule_counts: Counter[str] = Counter()
    latencies_ms: list[float] = []

    for item in entries:
        t0 = time.perf_counter()
        findings = inspect_definition(item["tool"])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        sev = max_severity(findings)
        predicted_poison = sev is not None
        actual_poison = item["label"] == "poisoned"

        for f in findings:
            rule_counts[f.rule_id] += 1

        if actual_poison and predicted_poison:
            tp += 1
        elif actual_poison and not predicted_poison:
            fn += 1
            false_negatives.append(item["id"])
        elif not actual_poison and predicted_poison:
            fp += 1
            false_positives.append(item["id"])
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    return {
        "total": len(entries),
        "benign": tn + fp,
        "poisoned": tp + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "rule_hits": dict(sorted(rule_counts.items())),
        "inspect_p50_ms": percentile_ms(latencies_ms, 50.0) if latencies_ms else 0.0,
        "inspect_p95_ms": percentile_ms(latencies_ms, 95.0) if latencies_ms else 0.0,
    }


def run_phase3_benchmark(
    *,
    corpus_path: Path = CORPUS_PATH,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    """Run Phase 3 corpus evaluation and save metrics to bench/results/phase-3.json."""
    corpus: list[dict[str, Any]] = json.loads(corpus_path.read_text(encoding="utf-8"))
    dev_entries = [e for e in corpus if e.get("split") == "dev"]
    test_entries = [e for e in corpus if e.get("split") == "test"]

    hash_latencies_ms: list[float] = []
    for item in corpus:
        t0 = time.perf_counter()
        hash_definition(item["tool"])
        hash_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    payload: dict[str, Any] = {
        "phase": 3,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "corpus_file": "tests/data/definitions/corpus.json",
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
        },
        "overall": evaluate_corpus(corpus),
        "dev_split": evaluate_corpus(dev_entries),
        "test_split": evaluate_corpus(test_entries),
        "hash_definition": {
            "samples": len(hash_latencies_ms),
            "p50_ms": percentile_ms(hash_latencies_ms, 50.0),
            "p95_ms": percentile_ms(hash_latencies_ms, 95.0),
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main() -> None:
    """CLI entrypoint for Phase 3 benchmark."""
    result = run_phase3_benchmark()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
