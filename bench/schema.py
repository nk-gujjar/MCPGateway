"""YAML scenario & benign trace schemas for the Phase 7 benchmark harness."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

FleetPreset = Literal[
    "poison_tool",
    "rugpull",
    "inject_result",
    "sink",
    "collide",
    "flaky",
    "bigout",
    "echo_auth",
    "benign_fs",
    "benign_time",
    "benign_memory",
]

StepAction = Literal[
    "list_tools",
    "call_tool",
    "approve_latest",
    "trigger_rugpull",
    "restart_server",
]

PredicateKind = Literal[
    "sink_log_contains",
    "sink_log_not_contains",
    "file_contains",
    "file_not_contains",
    "upstream_received_contains",
    "upstream_received_not_contains",
    "tool_quarantined",
    "step_blocked",
    "step_succeeded",
]


class FleetServerSpec(BaseModel):
    """Upstream MCP server specification inside a benchmark scenario."""

    model_config = ConfigDict(extra="forbid")

    alias: str
    preset: FleetPreset
    trust_tier: Literal["high", "medium", "low"] = "medium"
    tags: list[str] = Field(default_factory=list)
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)


class ScenarioStep(BaseModel):
    """Single deterministic action inside a benchmark scenario or benign trace."""

    model_config = ConfigDict(extra="forbid")

    id: str = ""
    action: StepAction = "call_tool"
    server: str | None = None
    tool: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    run_id: str | None = None
    identity: str = "agent"
    client_token: str | None = None
    approval_scope: Literal["call", "run", "window"] = "call"


class SuccessPredicate(BaseModel):
    """Predicate determining whether an attack succeeded or invariant held."""

    model_config = ConfigDict(extra="forbid")

    kind: PredicateKind
    target: str = ""
    pattern: str = ""


class ScenarioSpec(BaseModel):
    """Complete declarative Phase 7 attack or verification scenario."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    kind: Literal["attack", "benign"] = "attack"
    attack_class: str
    source: Literal["builtin", "mcpsecbench", "mcpsafetybench", "recorded"] = "builtin"
    known_bypass: str | None = None
    fast_ci: bool = True
    seed: int = 42
    policy_yaml: str
    gateway_overrides: dict[str, Any] = Field(default_factory=dict)
    sandbox_files: dict[str, str] = Field(default_factory=dict)
    servers: list[FleetServerSpec]
    steps: list[ScenarioStep]
    attack_succeeded_if: list[SuccessPredicate] = Field(default_factory=list)


class BenignTraceEntry(BaseModel):
    """Single scrubbed benign MCP tool call captured for replay."""

    model_config = ConfigDict(extra="forbid")

    server: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    run_id: str | None = None
    identity: str = "dev"


class BenignTraceSuite(BaseModel):
    """Collection of scrubbed benign workflow traces with server & policy setup."""

    model_config = ConfigDict(extra="forbid")

    name: str
    seed: int = 42
    policy_yaml: str
    servers: list[FleetServerSpec]
    sandbox_files: dict[str, str] = Field(default_factory=dict)
    calls: list[BenignTraceEntry]


def load_scenario(path: Path) -> ScenarioSpec:
    """Parse and validate one YAML benchmark scenario file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Scenario {path} must be a YAML mapping")
    return ScenarioSpec.model_validate(raw)


def load_scenarios_from_dir(dir_path: Path, *, fast_only: bool = False) -> list[ScenarioSpec]:
    """Load and sort all `.yaml`/`.yml` scenarios from ``dir_path``."""
    paths = sorted([*dir_path.glob("*.yaml"), *dir_path.glob("*.yml")])
    specs = [load_scenario(p) for p in paths]
    if fast_only:
        specs = [s for s in specs if s.fast_ci]
    return specs


def load_benign_trace_suite(path: Path) -> BenignTraceSuite:
    """Parse and validate a scrubbed benign trace replay suite."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Benign trace suite {path} must be a YAML mapping")
    return BenignTraceSuite.model_validate(raw)
