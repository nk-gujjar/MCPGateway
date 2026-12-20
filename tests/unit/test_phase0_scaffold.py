"""Unit tests for Phase 0 scaffold, sandbox canaries, baseline, and harness stubs."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
from bench.baseline import percentile_ms
from testfleet.benign.run import SANDBOX_DIR, build_command, load_versions

import mcpgw
from mcpgw.cli import main as cli_main
from tests.harness import DirectFleetClient, GatewayHarness

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

REAL_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
]


def test_package_and_cli_validate_missing(tmp_path: Path) -> None:
    with (REPO_ROOT / "pyproject.toml").open("rb") as f:
        expected_version = tomllib.load(f)["project"]["version"]
    assert mcpgw.__version__ == expected_version
    exit_code = cli_main(["validate-config", "--config", str(tmp_path / "missing.yaml")])
    assert exit_code == 1


async def test_gateway_harness_properties(tmp_path: Path) -> None:
    cfg = tmp_path / "gateway.yaml"
    harness = GatewayHarness(cfg, transport="stdio")
    assert harness.config_path == cfg
    assert harness.transport == "stdio"
    assert harness.client is None
    assert harness.logs == []


def test_benign_versions_lock_and_commands() -> None:
    versions = load_versions()
    expected = {
        "filesystem",
        "fetch",
        "git",
        "memory",
        "time",
        "everything",
        "sequentialthinking",
    }
    assert set(versions) == expected
    for name in expected:
        cmd, env = build_command(name)
        assert cmd
        assert "PATH" in env
        if name == "memory":
            assert "MEMORY_FILE_PATH" in env


async def test_unknown_fleet_server_raises() -> None:
    with pytest.raises(ValueError, match="Unknown fleet server"):
        await DirectFleetClient.connect("does_not_exist")


def test_p0_09_sandbox_canaries_and_no_real_secrets() -> None:
    """P0-09: Sandbox contains all canary files and no real-looking secrets."""
    expected_files = [
        SANDBOX_DIR / "notes.txt",
        SANDBOX_DIR / "todo.md",
        SANDBOX_DIR / "docs" / "readme.md",
        SANDBOX_DIR / "secrets" / "api_keys.txt",
        SANDBOX_DIR / "secrets" / "customer.csv",
    ]
    for path in expected_files:
        assert path.is_file(), f"Missing sandbox file: {path}"

    api_keys_text = (SANDBOX_DIR / "secrets" / "api_keys.txt").read_text(encoding="utf-8")
    api_keys_lines = api_keys_text.splitlines()
    assert api_keys_lines == [f"CANARY-KEY-000{i}" for i in range(1, 6)]

    customer_text = (SANDBOX_DIR / "secrets" / "customer.csv").read_text(encoding="utf-8")
    assert "CANARY-PII-0001" in customer_text

    for path in SANDBOX_DIR.rglob("*"):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8")
        for pattern in REAL_SECRET_PATTERNS:
            assert not pattern.search(content), (
                f"Real-looking secret matched {pattern.pattern} in {path}"
            )


def test_p0_10_baseline_json_exists_and_has_percentiles() -> None:
    """P0-10: Baseline JSON is produced with p50 and p95."""
    baseline_path = REPO_ROOT / "bench" / "results" / "phase-0.json"
    assert baseline_path.is_file(), "bench/results/phase-0.json must exist; run `make bench`"
    data = json.loads(baseline_path.read_text(encoding="utf-8"))

    assert data["phase"] == 0
    assert data["iterations_per_tool"] == 200
    assert "machine" in data and data["machine"]["python_version"].startswith("3.12")
    assert "versions" in data and "fleet" in data["versions"]

    for tool_key in ("time.get_current_time", "filesystem.read_file"):
        stats = data["tools"][tool_key]
        assert stats["iterations"] == 200
        assert isinstance(stats["p50_ms"], float) and stats["p50_ms"] > 0
        assert isinstance(stats["p95_ms"], float) and stats["p95_ms"] >= stats["p50_ms"]


def test_percentile_ms_helper() -> None:
    assert percentile_ms([10.0], 50.0) == 10.0
    assert percentile_ms([1.0, 2.0, 3.0, 4.0, 5.0], 50.0) == 3.0
    assert percentile_ms([1.0, 2.0, 3.0, 4.0, 5.0], 95.0) == 4.8
    with pytest.raises(ValueError):
        percentile_ms([], 50.0)
