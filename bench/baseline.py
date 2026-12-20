"""Direct-call latency baseline benchmark for mcpgw Phase 0."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testfleet.benign.run import SANDBOX_DIR, load_versions  # noqa: E402
from tests.harness import DirectFleetClient  # noqa: E402

DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-0.json"
DEFAULT_ITERATIONS = 200


def percentile_ms(samples_ms: list[float], pct: float) -> float:
    """Compute percentile (0..100) using linear interpolation."""
    if not samples_ms:
        raise ValueError("Cannot compute percentile of empty samples.")
    ordered = sorted(samples_ms)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    frac = rank - low
    value = ordered[low] + (ordered[high] - ordered[low]) * frac
    return round(value, 4)


def _node_version() -> str:
    for candidate in (
        "/opt/homebrew/opt/node/bin/node",
        "/opt/homebrew/opt/node@24/bin/node",
        shutil.which("node") or "",
    ):
        if candidate and Path(candidate).exists():
            try:
                return subprocess.check_output([candidate, "-v"], text=True, timeout=5).strip()
            except Exception:
                continue
    return "unknown"


async def _bench_tool(
    client: DirectFleetClient,
    tool_name: str,
    arguments: dict[str, Any],
    iterations: int,
) -> dict[str, Any]:
    # Short warmup before measuring steady-state direct call latency.
    for _ in range(3):
        warmup_res = await client.call_tool(tool_name, arguments)
        if warmup_res.is_error:
            raise RuntimeError(f"Warmup call failed for {tool_name}: {warmup_res.content}")

    latencies_ms: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        result = await client.call_tool(tool_name, arguments)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if result.is_error:
            raise RuntimeError(f"Tool call failed for {tool_name}: {result.content}")
        latencies_ms.append(elapsed_ms)

    return {
        "iterations": iterations,
        "p50_ms": percentile_ms(latencies_ms, 50.0),
        "p95_ms": percentile_ms(latencies_ms, 95.0),
        "mean_ms": round(statistics.mean(latencies_ms), 4),
        "min_ms": round(min(latencies_ms), 4),
        "max_ms": round(max(latencies_ms), 4),
    }


async def run_baseline(
    *,
    iterations: int = DEFAULT_ITERATIONS,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    """Run direct-call baseline against time and filesystem fleet servers."""
    time_client = await DirectFleetClient.connect("time")
    try:
        time_stats = await _bench_tool(
            time_client,
            "get_current_time",
            {"timezone": "UTC"},
            iterations,
        )
    finally:
        await time_client.close()

    fs_client = await DirectFleetClient.connect("filesystem")
    try:
        fs_stats = await _bench_tool(
            fs_client,
            "read_file",
            {"path": str(SANDBOX_DIR / "notes.txt")},
            iterations,
        )
    finally:
        await fs_client.close()

    payload: dict[str, Any] = {
        "phase": 0,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "iterations_per_tool": iterations,
        "machine": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "python_version": platform.python_version(),
            "node_version": _node_version(),
        },
        "versions": {
            "mcpgw": pkg_version("mcp-verigate"),
            "mcp": pkg_version("mcp"),
            "fleet": load_versions(),
        },
        "tools": {
            "time.get_current_time": time_stats,
            "filesystem.read_file": fs_stats,
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main() -> None:
    """CLI entrypoint for Phase 0 baseline benchmark."""
    result = asyncio.run(run_baseline())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
