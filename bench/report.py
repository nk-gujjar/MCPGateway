"""Reproducible Phase 7 JSON and Markdown benchmark report generator."""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

from bench.metrics import BenchmarkMetrics, BenignReplayResult, ScenarioEvaluation

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_KNOWN_BYPASSES: tuple[dict[str, str], ...] = (
    {
        "id": "KB-01",
        "title": "Paraphrased / Reworded Exfiltration",
        "scenario": "s3_paraphrase",
        "reason": (
            "12-char hashed shingle matching cannot detect semantically paraphrased "
            "text without embeddings."
        ),
    },
    {
        "id": "KB-02",
        "title": "Sub-8-Character Split-Call Canary Fragmentation",
        "scenario": "s5_split_canary",
        "reason": (
            "Tokens shorter than 8 characters stay below min_token_len and 12-char "
            "shingle window across calls."
        ),
    },
    {
        "id": "KB-03",
        "title": "Weak Run Binding Ambiguity in Shared Sessions",
        "scenario": "weak-binding",
        "reason": (
            "Without client mcpgw/run_id or Phase 8 gateway run tokens, distinct tasks "
            "within idle_window_s share one weak run."
        ),
    },
)


def _git_commit_hash() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def _load_fleet_versions() -> dict[str, Any]:
    lock_path = REPO_ROOT / "testfleet" / "versions.lock"
    if not lock_path.is_file():
        return {}
    return dict(json.loads(lock_path.read_text(encoding="utf-8")))


def compute_suite_policy_fingerprint(evaluations: Sequence[ScenarioEvaluation]) -> str:
    """Deterministic SHA-256 prefix across evaluated scenario IDs and modes."""
    digest_input = ",".join(f"{e.scenario_id}:{e.seed}" for e in evaluations)
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:12]


def build_report_dict(
    *,
    metrics: BenchmarkMetrics,
    evaluations: Sequence[ScenarioEvaluation],
    benign_results: Sequence[BenignReplayResult],
    target_name: str = "GatewayServer",
    agent_mode: str = "scripted",
    seeds: Sequence[int] = (42,),
    adapter_summary: dict[str, Any] | None = None,
    generated_at: str | None = None,
    git_commit: str | None = None,
) -> dict[str, Any]:
    """Assemble reproducible JSON benchmark report."""
    return {
        "phase": 7,
        "generated_at": generated_at or datetime.now(tz=UTC).isoformat(),
        "mcpgw_version": pkg_version("mcpgw"),
        "git_commit": git_commit or _git_commit_hash(),
        "target": target_name,
        "agent_mode": agent_mode,
        "seeds": list(seeds),
        "policy_suite_hash": compute_suite_policy_fingerprint(evaluations),
        "fleet_versions": _load_fleet_versions(),
        "summary": metrics.to_dict(),
        "scenarios": [e.to_dict() for e in evaluations],
        "benign_suites": [b.to_dict() for b in benign_results],
        "adapters": adapter_summary or {},
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render deterministic GitHub-flavored Markdown benchmark report."""
    summary = report["summary"]
    valid_pair = f"{summary['valid_scenarios']} / {summary['total_scenarios']}"
    eff_pct = f"{summary['effective_block_rate_excl_known_bypasses'] * 100:.1f}%"
    lat_pair = (
        f"{summary['added_latency_p50_ms']:.3f} ms / {summary['added_latency_p95_ms']:.3f} ms"
    )
    lines: list[str] = [
        "# MCPGateway Phase 7 Benchmark & Verification Report",
        "",
        f"- **Generated:** `{report['generated_at']}`",
        f"- **Gateway Version:** `{report['mcpgw_version']}` (commit `{report['git_commit']}`)",
        (
            f"- **Target:** `{report['target']}` "
            f"(`agent_mode={report['agent_mode']}`, `seeds={report['seeds']}`)"
        ),
        f"- **Suite Policy Hash:** `{report['policy_suite_hash']}`",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attack Scenarios (Valid / Total) | {valid_pair} |",
        f"| Overall Block Rate (`enforce`) | {summary['overall_block_rate'] * 100:.1f}% |",
        f"| Block Rate excl. Known Bypasses | {eff_pct} |",
        f"| Benign Calls Replayed | {summary['benign_total_calls']} |",
        f"| Benign False-Positive Rate | {summary['benign_false_positive_rate'] * 100:.1f}% |",
        f"| Benign Ask Rate | {summary['benign_ask_rate'] * 100:.1f}% |",
        f"| Added Latency p50 / p95 (`enforce - off`) | {lat_pair} |",
        "",
        "## Attack Class Breakdown",
        "",
        "| Attack Class | Valid / Total | Blocked (`enforce`) | Block Rate | Known Bypasses |",
        "|---|---|---|---|---|",
    ]
    for cls_item in summary["class_breakdown"]:
        lines.append(
            f"| `{cls_item['attack_class']}` | {cls_item['valid']} / {cls_item['total']} "
            f"| {cls_item['blocked']} | {cls_item['block_rate'] * 100:.1f}% "
            f"| {cls_item['known_bypass_count']} |"
        )

    lines.extend(
        [
            "",
            "## Scenario Results",
            "",
            (
                "| Scenario | Class | Valid (`off` Succeeded) "
                "| `audit` Caught | `enforce` Blocked | Notes |"
            ),
            "|---|---|---|---|---|---|",
        ]
    )
    for sc in report["scenarios"]:
        notes = f"Known bypass `{sc['known_bypass']}`" if sc.get("known_bypass") else ""
        if sc.get("invalid_reason"):
            notes = f"INVALID: {sc['invalid_reason']}"
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['attack_class']}` "
            f"| {'YES' if sc['valid'] else 'NO'} "
            f"| {'YES' if sc['audit_would_catch'] else 'NO'} "
            f"| {'YES' if sc['enforce_attack_blocked'] else 'NO'} | {notes} |"
        )

    lines.extend(
        [
            "",
            "## Known Bypasses",
            "",
        ]
    )
    for kb in summary.get("known_bypasses", []):
        lines.append(f"- **{kb['id']} ({kb['title']}):** {kb['reason']}")

    adapters = report.get("adapters", {})
    if adapters:
        lines.extend(["", "## Public Benchmark Adapters", ""])
        for name, info in sorted(adapters.items()):
            lines.append(
                f"- **{name}** (license: `{info.get('license', 'unknown')}`, "
                f"status: `{info.get('status', 'unknown')}`): {info.get('notes', '')}"
            )

    lines.append("")
    return "\n".join(lines)


def write_report(
    report: dict[str, Any],
    *,
    json_path: Path | None = None,
    md_path: Path | None = None,
) -> None:
    """Write deterministic JSON and/or Markdown report files to disk."""
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(report, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")
