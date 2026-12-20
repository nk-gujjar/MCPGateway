"""Phase 6 benchmark: Ed25519 checkpoint signing, OTel telemetry overhead, and offline verify."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.baseline import percentile_ms  # noqa: E402
from mcpgw.evidence import (  # noqa: E402
    EvidenceInput,
    EvidenceStore,
    generate_ed25519_keypair,
    load_private_key,
    load_public_keyring,
)
from mcpgw.obs import TelemetryManager  # noqa: E402

DEFAULT_OUTPUT = REPO_ROOT / "bench" / "results" / "phase-6.json"


def bench_evidence_and_telemetry_overhead(
    iterations: int = 500,
    checkpoint_every_n: int = 100,
) -> dict[str, Any]:
    """Compare unsigned evidence append vs signed checkpoint cadence + OTel span/metric emission."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        priv = tmp_path / "bench.key"
        pub = tmp_path / "bench.pub"
        generate_ed25519_keypair(priv, pub)
        signer = load_private_key(priv)
        keyring = load_public_keyring([pub])

        # 1. Baseline: unsigned evidence append only.
        base_store = EvidenceStore(tmp_path / "baseline.db")
        base_samples: list[float] = []
        try:
            for idx in range(iterations):
                t0 = time.perf_counter()
                base_store.append_sync(
                    EvidenceInput(
                        kind="call",
                        request_id=f"b-{idx}",
                        run_id="bench-run",
                        identity="dev",
                        server="fs",
                        tool="read_file",
                        args_hash="0" * 64,
                        decision="allow",
                        reason="allow.rule",
                        mode="enforce",
                    )
                )
                base_samples.append((time.perf_counter() - t0) * 1000.0)
        finally:
            base_store.close()

        # 2. Phase 6 path: evidence append + OTel span/metrics + periodic Ed25519 checkpoint.
        obs_store = EvidenceStore(tmp_path / "obs.db")
        span_exp = InMemorySpanExporter()
        metric_reader = InMemoryMetricReader()
        telemetry = TelemetryManager(
            service_name="mcpgw-bench",
            enabled=True,
            span_exporter=span_exp,
            metric_reader=metric_reader,
        )
        obs_samples: list[float] = []
        sign_samples: list[float] = []
        try:
            for idx in range(iterations):
                t0 = time.perf_counter()
                with telemetry.start_span("mcpgw.tools.call", attributes={"mcpgw.server": "fs"}):
                    with telemetry.start_span("mcpgw.policy", attributes={"mcpgw.phase": "fast"}):
                        pass
                    obs_store.append_sync(
                        EvidenceInput(
                            kind="call",
                            request_id=f"p6-{idx}",
                            run_id="bench-run",
                            identity="dev",
                            server="fs",
                            tool="read_file",
                            args_hash="0" * 64,
                            decision="allow",
                            reason="allow.rule",
                            mode="enforce",
                        )
                    )
                    if (idx + 1) % checkpoint_every_n == 0:
                        st0 = time.perf_counter()
                        obs_store.create_checkpoint_sync(signer)
                        sign_samples.append((time.perf_counter() - st0) * 1000.0)
                    telemetry.record_tool_call(server="fs", tool="read_file")
                    telemetry.record_decision(decision="allow", reason="allow.rule", mode="enforce")
                    telemetry.record_latencies(
                        gateway_ms=0.2,
                        upstream_ms=1.0,
                        mode="enforce",
                        decision="allow",
                        server="fs",
                        tool="read_file",
                    )
                obs_samples.append((time.perf_counter() - t0) * 1000.0)

            vt0 = time.perf_counter()
            verify_res = obs_store.verify_chain(public_keys=keyring)
            verify_ms = (time.perf_counter() - vt0) * 1000.0
            assert verify_res.ok
            assert verify_res.checked_count == iterations
            cp_count = verify_res.checkpoint_count
        finally:
            telemetry.shutdown()
            obs_store.close()

    base_p50 = round(percentile_ms(base_samples, 50.0), 4)
    base_p95 = round(percentile_ms(base_samples, 95.0), 4)
    obs_p50 = round(percentile_ms(obs_samples, 50.0), 4)
    obs_p95 = round(percentile_ms(obs_samples, 95.0), 4)
    sign_p95 = round(percentile_ms(sign_samples, 95.0), 4) if sign_samples else 0.0
    return {
        "iterations": iterations,
        "checkpoint_every_n": checkpoint_every_n,
        "checkpoints": cp_count,
        "baseline_p50_ms": base_p50,
        "baseline_p95_ms": base_p95,
        "obs_and_checkpoint_p50_ms": obs_p50,
        "obs_and_checkpoint_p95_ms": obs_p95,
        "delta_p50_ms": round(max(0.0, obs_p50 - base_p50), 4),
        "ed25519_checkpoint_p95_ms": sign_p95,
        "verify_chain_ms": round(verify_ms, 4),
    }


def main() -> int:
    metrics = bench_evidence_and_telemetry_overhead(iterations=1000, checkpoint_every_n=100)
    payload: dict[str, Any] = {
        "phase": 6,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "mcpgw_version": pkg_version("mcp-verigate"),
        "evidence_and_obs": metrics,
    }
    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUTPUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote Phase 6 benchmark results to {DEFAULT_OUTPUT}")
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
