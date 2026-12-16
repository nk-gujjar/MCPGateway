"""Concurrent client throughput, p99 latency, and memory benchmark (`mcpgw bench load`)."""

from __future__ import annotations

import asyncio
import json
import resource
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx
from mcp import types

import mcpgw

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.baseline import percentile_ms  # noqa: E402
from mcpgw.edge.gateway import GatewayServer  # noqa: E402
from mcpgw.identity import generate_api_key  # noqa: E402
from mcpgw.policy import parse_policy_text  # noqa: E402
from mcpgw.registry.config import (  # noqa: E402
    ApiKeyAuthConfig,
    GatewayConfig,
    IdentityConfig,
    ListenConfig,
    PinsConfig,
    RunsConfig,
    ServerConfig,
    StorageConfig,
)
from mcpgw.storage import (  # noqa: E402
    InMemoryRedis,
    SqlAlchemyEvidenceStore,
    SqlAlchemyPinStore,
    create_gateway_engine,
)
from mcpgw.storage.redis_stores import RedisRunStore  # noqa: E402

DEFAULT_LOAD_JSON = REPO_ROOT / "bench" / "results" / "load.json"
DEFAULT_LOAD_MD = REPO_ROOT / "bench" / "results" / "load.md"


class _FastInMemoryUpstream:
    """Zero-subprocess in-memory MCP upstream isolating gateway overhead under concurrency."""

    def __init__(self, alias: str = "time") -> None:
        self.alias = alias
        self.timeout_s = 5.0
        self.on_tools_changed: Callable[[], Awaitable[None] | None] | None = None

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def health(self) -> Any:
        return type("Health", (), {"healthy": True, "detail": "ok", "restarts": 0})()

    async def list_tools(self) -> list[types.Tool]:
        return [
            types.Tool(
                name="get_current_time",
                description="Return current UTC time.",
                input_schema={"type": "object", "properties": {"timezone": {"type": "string"}}},
            )
        ]

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text='{"timezone":"UTC"}')],
            is_error=False,
        )


def _rss_mb() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports bytes; Linux reports KiB.
    if sys.platform == "darwin":
        return raw / (1024.0 * 1024.0)
    return raw / 1024.0


async def _run_one_sweep(
    *,
    num_clients: int,
    calls_per_client: int,
    backend: Literal["sqlite", "ha-memory"],
) -> dict[str, Any]:
    raw_key, key_hash = generate_api_key("load-client")
    policy = parse_policy_text(
        """
version: 1
defaults:
  decision: deny
tags:
  "time.*": [read_only, idempotent]
rules:
  - id: allow-time
    match: { group: engineers, server: time }
    decision: allow
"""
    )

    with tempfile.TemporaryDirectory(prefix="mcpgw-load-") as td:
        tmp = Path(td)
        db_path = tmp / "load.db"
        cfg = GatewayConfig(
            version=1,
            mode="enforce",
            listen=ListenConfig(
                host="127.0.0.1", port=8787, stateless_http=True, json_response=True
            ),
            storage=StorageConfig(url=f"sqlite:///{db_path}"),
            pins=PinsConfig(first_seen="tofu"),
            runs=RunsConfig(idle_window_s=900.0, ttl_s=86_400.0),
            identities=[
                IdentityConfig(
                    id="load-client",
                    groups=["engineers"],
                    auth=ApiKeyAuthConfig(type="api_key", key_hash=key_hash),
                )
            ],
            servers=[
                ServerConfig(alias="time", transport="stdio", command="echo", trust_tier="high")
            ],
        )

        redis_double = InMemoryRedis() if backend == "ha-memory" else None
        extra_kwargs: dict[str, Any] = {}
        engine = None
        if backend == "ha-memory" and redis_double is not None:
            engine = create_gateway_engine(f"sqlite:///{db_path}")
            extra_kwargs = {
                "evidence": SqlAlchemyEvidenceStore(str(db_path), engine=engine),
                "pins": SqlAlchemyPinStore(str(db_path), engine=engine),
                "runs": RedisRunStore(redis_double),
                "redis_client": redis_double,
            }

        gw = GatewayServer(cfg, policy=policy, **extra_kwargs)
        # Swap subprocess upstream for zero-jitter in-memory upstream.
        gw.registry._upstreams["time"] = _FastInMemoryUpstream("time")
        app = gw.build_http_app(host="127.0.0.1")

        await gw.registry.refresh(notify_on_change=False)
        latencies_ms: list[float] = []
        errors = 0

        tracemalloc.start()
        try:
            async with (
                gw.server.session_manager.run(),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://127.0.0.1:8787",
                ) as client,
            ):
                base_headers = {
                    "Authorization": f"Bearer {raw_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "time__get_current_time",
                }

                async def _client_worker(cid: int) -> None:
                    nonlocal errors
                    for step in range(calls_per_client):
                        payload = {
                            "jsonrpc": "2.0",
                            "id": f"c{cid}-{step}",
                            "method": "tools/call",
                            "params": {
                                "name": "time__get_current_time",
                                "arguments": {"timezone": "UTC"},
                                "_meta": {
                                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                    "io.modelcontextprotocol/clientCapabilities": {},
                                    "mcpgw/run_id": f"load-run-{cid}",
                                },
                            },
                        }
                        t0 = time.perf_counter()
                        resp = await client.post("/mcp", headers=base_headers, json=payload)
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        latencies_ms.append(dt_ms)
                        if resp.status_code != 200:
                            errors += 1

                wall_t0 = time.perf_counter()
                await asyncio.gather(*(_client_worker(i) for i in range(num_clients)))
                wall_s = max(1e-6, time.perf_counter() - wall_t0)
        finally:
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            await gw.registry.close_all()
            if engine is not None:
                extra_kwargs["evidence"].close()
                extra_kwargs["pins"].close()
                engine.dispose()
            gw.evidence.close()
            gw.pins.close()
            gw.runs.close()
            gw.approvals.close()
            gw.credentials.close()

    total_requests = len(latencies_ms)
    return {
        "backend": backend,
        "concurrent_clients": num_clients,
        "calls_per_client": calls_per_client,
        "total_requests": total_requests,
        "errors": errors,
        "wall_seconds": round(wall_s, 4),
        "throughput_rps": round(total_requests / wall_s, 2),
        "p50_ms": round(percentile_ms(latencies_ms, 50.0), 3),
        "p95_ms": round(percentile_ms(latencies_ms, 95.0), 3),
        "p99_ms": round(percentile_ms(latencies_ms, 99.0), 3),
        "peak_heap_mb": round(peak_bytes / (1024.0 * 1024.0), 2),
        "process_rss_mb": round(_rss_mb(), 2),
    }


async def run_load_benchmark(
    *,
    client_counts: Sequence[int] = (50, 100, 500),
    calls_per_client: int = 4,
    backends: Sequence[Literal["sqlite", "ha-memory"]] = ("sqlite", "ha-memory"),
    out_json: Path | None = DEFAULT_LOAD_JSON,
    out_md: Path | None = DEFAULT_LOAD_MD,
) -> dict[str, Any]:
    """Run concurrency sweep and persist JSON + Markdown load benchmark report."""
    results: list[dict[str, Any]] = []
    for backend in backends:
        for n_clients in client_counts:
            results.append(
                await _run_one_sweep(
                    num_clients=n_clients,
                    calls_per_client=calls_per_client,
                    backend=backend,
                )
            )

    report = {
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "mcpgw_version": mcpgw.__version__,
        "protocol": "MCP 2026-07-28 stateless HTTP + Bearer auth + enforce policy + evidence",
        "sweeps": results,
    }
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if out_md is not None:
        lines = [
            "# mcpgw Concurrent Load & Memory Benchmark",
            "",
            f"- **Generated:** `{report['generated_at']}`",
            f"- **Gateway Version:** `{report['mcpgw_version']}`",
            f"- **Workload:** `{report['protocol']}`",
            "",
            (
                "| Backend | Clients | Total Reqs | Throughput (RPS) | p50 (ms) "
                "| p95 (ms) | p99 (ms) | Peak Heap (MB) | RSS (MB) | Errors |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for s in results:
            lines.append(
                f"| `{s['backend']}` | {s['concurrent_clients']} | {s['total_requests']} "
                f"| {s['throughput_rps']:.1f} | {s['p50_ms']:.2f} | {s['p95_ms']:.2f} "
                f"| {s['p99_ms']:.2f} | {s['peak_heap_mb']:.2f} | {s['process_rss_mb']:.2f} "
                f"| {s['errors']} |"
            )
        lines.append("")
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text("\n".join(lines), encoding="utf-8")
    return report
