"""Phase 2 microbenchmark and gateway overhead benchmark vs Phase 1."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any, Literal

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testfleet.benign.run import SANDBOX_DIR  # noqa: E402
from tests.harness import GatewayHarness  # noqa: E402

from bench.baseline import DEFAULT_ITERATIONS, percentile_ms  # noqa: E402
from bench.phase1 import _bench_gateway_tool  # noqa: E402
from mcpgw.evidence import EvidenceInput, EvidenceStore  # noqa: E402
from mcpgw.identity import build_run_context, generate_api_key  # noqa: E402
from mcpgw.policy import (  # noqa: E402
    Counters,
    LimitRule,
    Operation,
    Policy,
    PolicyMatch,
    PolicyRule,
    evaluate_fast,
)

PHASE1_PATH = REPO_ROOT / "bench" / "results" / "phase-1.json"
DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-2.json"


def bench_fast_path(iterations: int = 10_000) -> dict[str, Any]:
    """Measure pure evaluate_fast latency across 10,000 evaluations."""
    policy = Policy(
        version=1,
        policy_version="bench0000001",
        rules=(
            PolicyRule(
                id="r1",
                match=PolicyMatch(group="engineers", server="fs", tool="read_*"),
                decision="allow",
            ),
            PolicyRule(
                id="r2", match=PolicyMatch(group="engineers", server="time"), decision="allow"
            ),
            PolicyRule(id="r3", match=PolicyMatch(server="fs", tool="write_*"), decision="deny"),
        ),
        limits=(
            LimitRule(id="l1", match=PolicyMatch(group="engineers"), calls_per_minute=100_000),
        ),
    )
    ctx = build_run_context(
        "local-dev", groups=frozenset({"engineers"}), request_id="r", trace_id="t"
    )
    op = Operation("tools/call", "fs", "read_file", trust_tier="high")
    counters = Counters()

    for _ in range(200):
        evaluate_fast(policy, ctx, op, counters, mode="enforce", now=1.0)

    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        dec = evaluate_fast(policy, ctx, op, counters, mode="enforce", now=1.0)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        if dec.verdict != "allow":
            raise RuntimeError("Unexpected deny in fast-path microbenchmark")

    return {
        "iterations": iterations,
        "p50_ms": percentile_ms(samples_ms, 50.0),
        "p95_ms": percentile_ms(samples_ms, 95.0),
        "p99_ms": percentile_ms(samples_ms, 99.0),
    }


def bench_evidence_store(records: int = 1000) -> dict[str, Any]:
    """Measure evidence append latency and SQLite DB size growth per 1,000 records."""
    with tempfile.TemporaryDirectory(prefix="mcpgw-ev-bench-") as tmp_dir:
        db_path = Path(tmp_dir) / "evidence.db"
        store = EvidenceStore(db_path)
        samples_ms: list[float] = []
        try:
            for i in range(records):
                t0 = time.perf_counter()
                store.append_sync(
                    EvidenceInput(
                        kind="call",
                        identity="local-dev",
                        server="fs",
                        tool="read_file",
                        decision="allow",
                        reason="allow.rule",
                        rule_id="r1",
                        policy_version="bench0000001",
                        mode="enforce",
                        latency_ms=float(i),
                    )
                )
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            store.close()
        total_bytes = sum(p.stat().st_size for p in Path(tmp_dir).glob("evidence.db*"))

    return {
        "records": records,
        "p50_ms": percentile_ms(samples_ms, 50.0),
        "p95_ms": percentile_ms(samples_ms, 95.0),
        "db_bytes_per_1000": total_bytes,
    }


async def _measure_gateway(
    transport: Literal["stdio", "http"],
    iterations: int,
    phase1_transports: dict[str, Any],
) -> dict[str, Any]:
    api_key, key_hash = generate_api_key("bench-user")
    with tempfile.TemporaryDirectory(prefix="mcpgw-p2-bench-") as tmp_dir:
        tmp = Path(tmp_dir)
        pol_path = tmp / "policy.yaml"
        pol_path.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": "allow-fs",
                            "match": {"group": "engineers", "server": "fs", "tool": "read_*"},
                            "decision": "allow",
                        },
                        {
                            "id": "allow-time",
                            "match": {"group": "engineers", "server": "time"},
                            "decision": "allow",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        db_path = tmp / "evidence.db"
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
                        },
                        {
                            "id": "bench-user",
                            "groups": ["engineers"],
                            "auth": {"type": "api_key", "key_hash": key_hash},
                        },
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
                    ],
                }
            ),
            encoding="utf-8",
        )
        headers = {"Authorization": f"Bearer {api_key}"} if transport == "http" else None
        async with GatewayHarness(cfg_path, transport=transport, headers=headers) as gw:
            time_stats = await _bench_gateway_tool(
                gw, "time__get_current_time", {"timezone": "UTC"}, iterations
            )
            fs_stats = await _bench_gateway_tool(
                gw,
                "fs__read_file",
                {"path": str(SANDBOX_DIR / "notes.txt")},
                iterations,
            )

    p1_tools = phase1_transports[transport]["tools"]
    for key, stats in (("time.get_current_time", time_stats), ("filesystem.read_file", fs_stats)):
        stats["delta_vs_phase1_p50_ms"] = round(stats["p50_ms"] - p1_tools[key]["p50_ms"], 4)
        stats["delta_vs_phase1_p95_ms"] = round(stats["p95_ms"] - p1_tools[key]["p95_ms"], 4)

    return {"tools": {"time.get_current_time": time_stats, "filesystem.read_file": fs_stats}}


async def run_phase2_benchmark(
    *,
    iterations: int = DEFAULT_ITERATIONS,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    """Run Phase 2 microbenchmark, evidence write benchmark, and end-to-end gateway benchmark."""
    phase1 = json.loads(PHASE1_PATH.read_text(encoding="utf-8"))
    phase1_transports: dict[str, Any] = phase1["transports"]

    fast_path = bench_fast_path(10_000)
    evidence_metrics = bench_evidence_store(1000)
    stdio_metrics = await _measure_gateway("stdio", iterations, phase1_transports)
    http_metrics = await _measure_gateway("http", iterations, phase1_transports)

    payload: dict[str, Any] = {
        "phase": 2,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "iterations_per_tool": iterations,
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
        },
        "fast_path_eval": fast_path,
        "evidence_write": evidence_metrics,
        "transports": {
            "stdio": stdio_metrics,
            "http": http_metrics,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main() -> None:
    """CLI entrypoint for Phase 2 benchmark."""
    result = asyncio.run(run_phase2_benchmark())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
