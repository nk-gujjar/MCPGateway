"""Phase 1 pass-through overhead benchmark compared against Phase 0 direct-call baseline."""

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

BASELINE_PATH = REPO_ROOT / "bench" / "results" / "phase-0.json"
DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-1.json"


def _benign_entry(alias: str, fleet_name: str) -> dict[str, Any]:
    return {
        "alias": alias,
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "testfleet.benign.run", fleet_name],
    }


async def _bench_gateway_tool(
    gw: GatewayHarness,
    tool_name: str,
    arguments: dict[str, Any],
    iterations: int,
) -> dict[str, Any]:
    for _ in range(3):
        warm = await gw.call_tool(tool_name, arguments)
        if warm.is_error:
            raise RuntimeError(f"Warmup call failed for {tool_name}: {warm.content}")

    latencies_ms: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        res = await gw.call_tool(tool_name, arguments)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if res.is_error:
            raise RuntimeError(f"Tool call failed for {tool_name}: {res.content}")
        latencies_ms.append(elapsed_ms)

    return {
        "iterations": iterations,
        "p50_ms": percentile_ms(latencies_ms, 50.0),
        "p95_ms": percentile_ms(latencies_ms, 95.0),
        "min_ms": round(min(latencies_ms), 4),
        "max_ms": round(max(latencies_ms), 4),
    }


async def _measure_transport(
    transport: Literal["stdio", "http"],
    iterations: int,
    baseline_tools: dict[str, Any],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="mcpgw-p1-bench-") as tmp_dir:
        cfg_path = Path(tmp_dir) / "gateway.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "mode": "off",
                    "servers": [
                        _benign_entry("fs", "filesystem"),
                        _benign_entry("git", "git"),
                        _benign_entry("memory", "memory"),
                        _benign_entry("time", "time"),
                        {
                            "alias": "collide",
                            "transport": "stdio",
                            "command": sys.executable,
                            "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        t0 = time.perf_counter()
        async with GatewayHarness(cfg_path, transport=transport) as gw:
            startup_ms = round((time.perf_counter() - t0) * 1000.0, 4)

            list_samples: list[float] = []
            for _ in range(10):
                ls_start = time.perf_counter()
                await gw.list_tools()
                list_samples.append((time.perf_counter() - ls_start) * 1000.0)

            time_stats = await _bench_gateway_tool(
                gw,
                "time__get_current_time",
                {"timezone": "UTC"},
                iterations,
            )
            fs_stats = await _bench_gateway_tool(
                gw,
                "fs__read_file",
                {"path": str(SANDBOX_DIR / "notes.txt")},
                iterations,
            )

        time_base = baseline_tools["time.get_current_time"]
        fs_base = baseline_tools["filesystem.read_file"]
        time_stats["overhead_p50_ms"] = round(time_stats["p50_ms"] - time_base["p50_ms"], 4)
        time_stats["overhead_p95_ms"] = round(time_stats["p95_ms"] - time_base["p95_ms"], 4)
        fs_stats["overhead_p50_ms"] = round(fs_stats["p50_ms"] - fs_base["p50_ms"], 4)
        fs_stats["overhead_p95_ms"] = round(fs_stats["p95_ms"] - fs_base["p95_ms"], 4)

        return {
            "startup_ms": startup_ms,
            "list_5_upstreams": {
                "iterations": len(list_samples),
                "p50_ms": percentile_ms(list_samples, 50.0),
                "p95_ms": percentile_ms(list_samples, 95.0),
            },
            "tools": {
                "time.get_current_time": time_stats,
                "filesystem.read_file": fs_stats,
            },
        }


async def run_phase1_benchmark(
    *,
    iterations: int = DEFAULT_ITERATIONS,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    """Run Phase 1 pass-through benchmark on stdio and HTTP and save JSON results."""
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    baseline_tools: dict[str, Any] = baseline["tools"]

    stdio_metrics = await _measure_transport("stdio", iterations, baseline_tools)
    http_metrics = await _measure_transport("http", iterations, baseline_tools)

    payload: dict[str, Any] = {
        "phase": 1,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "iterations_per_tool": iterations,
        "baseline_file": "bench/results/phase-0.json",
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
        },
        "transports": {
            "stdio": stdio_metrics,
            "http": http_metrics,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main() -> None:
    """CLI entrypoint for Phase 1 benchmark."""
    result = asyncio.run(run_phase1_benchmark())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
