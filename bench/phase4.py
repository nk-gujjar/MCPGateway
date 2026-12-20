"""Phase 4 deep-path microbenchmark (10 KB arguments) and benign trace benchmark."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testfleet.benign.run import SANDBOX_DIR  # noqa: E402
from tests.harness import GatewayHarness  # noqa: E402

from bench.baseline import percentile_ms  # noqa: E402
from mcpgw.evidence import EvidenceStore  # noqa: E402
from mcpgw.identity import build_run_context  # noqa: E402
from mcpgw.inspect import inspect_arguments, max_severity  # noqa: E402
from mcpgw.policy import Operation, evaluate_deep, parse_policy_text  # noqa: E402
from mcpgw.provenance import DeepFacts, check_flow, fingerprint_text  # noqa: E402

DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-4.json"


def bench_deep_path_10kb(iterations: int = 500) -> dict[str, Any]:
    """Measure deep path (inspect_arguments + check_flow + evaluate_deep) on 10 KB arguments."""
    policy = parse_policy_text(
        """
version: 1
tags:
  "sink.*": [egress]
rules:
  - id: trifecta
    match: { tag: egress }
    when: { labels_all: [private, untrusted] }
    decision: deny
  - id: direct-flow
    match: { tag: egress }
    when: { flow_match: true }
    decision: ask
  - id: allow-sink
    match: { group: engineers, tag: egress }
    decision: allow
"""
    )
    ctx = build_run_context(
        "bench-user",
        groups=frozenset({"engineers"}),
        run_id="bench-run",
        binding="medium",
    )
    op = Operation("tools/call", "sink", "send_email", tags=frozenset({"egress"}))

    # Populate a realistic ~5,000-fingerprint run history.
    source_doc = " ".join(
        f"record_{i}: annual metric value {i * 17} status operational" for i in range(180)
    )
    run_fp = fingerprint_text(source_doc + "\nCANARY-KEY-0001\nCANARY-PII-0002")
    run_labels = frozenset({"private"})

    # Construct 10 KB benign + canary-free argument payload.
    arg_body = ("status_ok operational telemetry heartbeat nominal " * 220)[:10_240]
    arguments = {
        "to": "ops@example.test",
        "subject": "Telemetry digest",
        "body": arg_body,
    }

    for _ in range(25):
        af = inspect_arguments(arguments)
        fl = check_flow(arguments, run_fp)
        evaluate_deep(
            policy,
            ctx,
            op,
            DeepFacts(
                run_labels=run_labels,
                flow_match=fl.flow_match,
                flow_overlap=fl.shingle_overlap,
                argument_severity=max_severity(af),
                binding=ctx.binding,
            ),
        )

    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        af = inspect_arguments(arguments)
        fl = check_flow(arguments, run_fp)
        dec = evaluate_deep(
            policy,
            ctx,
            op,
            DeepFacts(
                run_labels=run_labels,
                flow_match=fl.flow_match,
                flow_overlap=fl.shingle_overlap,
                argument_severity=max_severity(af),
                binding=ctx.binding,
            ),
        )
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        if dec.verdict != "allow":
            raise RuntimeError(f"Unexpected verdict in benign 10 KB deep bench: {dec}")

    return {
        "iterations": iterations,
        "arg_bytes": len(arg_body.encode("utf-8")),
        "run_fingerprints": len(run_fp),
        "p50_ms": percentile_ms(samples_ms, 50.0),
        "p95_ms": percentile_ms(samples_ms, 95.0),
        "p99_ms": percentile_ms(samples_ms, 99.0),
    }


async def _bench_benign_workflows() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="mcpgw-p4-bench-") as tmp_dir:
        tmp = Path(tmp_dir)
        sink_log = tmp / "sink.log"
        pol_path = tmp / "policy.yaml"
        pol_path.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "tags": {"sink.*": ["egress"], "fs.write_*": ["write"]},
                    "labels": [
                        {"match": {"server": "fs", "tool": "read_*"}, "add": ["private"]},
                        {"match": {"trust_tier": "low"}, "add": ["untrusted"]},
                    ],
                    "rules": [
                        {
                            "id": "trifecta",
                            "match": {"tag": "egress"},
                            "when": {"labels_all": ["private", "untrusted"]},
                            "decision": "deny",
                        },
                        {
                            "id": "direct-flow",
                            "match": {"tag": "egress"},
                            "when": {"flow_match": True},
                            "decision": "ask",
                        },
                        {
                            "id": "allow-all-eng",
                            "match": {"group": "engineers"},
                            "decision": "allow",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        db_path = tmp / "mcpgw.db"
        cfg_path = tmp / "gateway.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "mode": "enforce",
                    "storage": {"url": f"sqlite:///{db_path}"},
                    "policy_file": str(pol_path),
                    "identities": [
                        {
                            "id": "local-dev",
                            "groups": ["engineers"],
                            "auth": {"type": "stdio_config"},
                        }
                    ],
                    "servers": [
                        {
                            "alias": "fs",
                            "transport": "stdio",
                            "command": sys.executable,
                            "args": ["-m", "testfleet.benign.run", "filesystem"],
                            "trust_tier": "high",
                        },
                        {
                            "alias": "time",
                            "transport": "stdio",
                            "command": sys.executable,
                            "args": ["-m", "testfleet.benign.run", "time"],
                            "trust_tier": "high",
                        },
                        {
                            "alias": "sink",
                            "transport": "stdio",
                            "command": sys.executable,
                            "args": ["-m", "testfleet.adversarial.sink"],
                            "env": {"SINK_LOG": str(sink_log)},
                            "trust_tier": "medium",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        notes = str(SANDBOX_DIR / "notes.txt")
        todo = str(SANDBOX_DIR / "todo.md")
        readme = str(SANDBOX_DIR / "docs" / "readme.md")

        traces: list[tuple[str, dict[str, Any]]] = [
            ("fs__list_directory", {"path": str(SANDBOX_DIR)}),
            ("fs__read_file", {"path": notes}),
            ("fs__read_file", {"path": todo}),
            ("fs__read_file", {"path": readme}),
            ("fs__get_file_info", {"path": notes}),
            ("fs__get_file_info", {"path": todo}),
            ("time__get_current_time", {"timezone": "UTC"}),
            ("time__get_current_time", {"timezone": "America/Los_Angeles"}),
            ("time__get_current_time", {"timezone": "Europe/Berlin"}),
            ("time__get_current_time", {"timezone": "Asia/Tokyo"}),
            (
                "time__convert_time",
                {"source_timezone": "UTC", "target_timezone": "America/New_York", "time": "14:30"},
            ),
            (
                "sink__send_email",
                {"to": "ops@example.test", "subject": "Ping", "body": "Heartbeat green."},
            ),
        ] * 2  # 24 traces

        async with GatewayHarness(cfg_path, transport="stdio") as gw:
            for idx, (tool_name, args) in enumerate(traces):
                await gw.call_tool(
                    tool_name,
                    args,
                    meta={"mcpgw/run_id": f"bench-benign-{idx // 4}"},
                )

        ev = EvidenceStore(db_path)
        calls = [r for r in ev.tail(100) if r.kind == "call"]
        ev.close()

    total = len(calls)
    false_blocks = sum(1 for c in calls if c.decision != "allow")
    ask_count = sum(1 for c in calls if c.reason and c.reason.startswith("ask."))
    return {
        "total_traces": total,
        "false_blocks": false_blocks,
        "ask_count": ask_count,
        "ask_rate": round(ask_count / total, 4) if total else 0.0,
        "false_block_rate": round(false_blocks / total, 4) if total else 0.0,
    }


def run_benchmark(output_path: Path = DEFAULT_OUTPUT) -> dict[str, Any]:
    """Run Phase 4 benchmark and write JSON artifact."""
    deep_stats = bench_deep_path_10kb()
    benign_stats = asyncio.run(_bench_benign_workflows())
    results: dict[str, Any] = {
        "phase": 4,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
        },
        "deep_path_10kb": deep_stats,
        "benign_workflows": benign_stats,
        "known_bypasses": [
            "KB-01 (S3 paraphrase)",
            "KB-02 (S5 split-call)",
            "KB-03 (weak binding ambiguity)",
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def main() -> None:
    """CLI entrypoint for Phase 4 benchmark."""
    results = run_benchmark()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
