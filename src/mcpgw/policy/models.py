"""Pure data structures for policy evaluation, rate limits, budgets, and loop detection."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from mcpgw.inspect.models import Severity

BindingLevel = Literal["strong", "medium", "weak", "none"]


@dataclass(frozen=True)
class Operation:
    """Operation descriptor passed into policy evaluation."""

    method: str
    server: str
    tool: str
    tags: frozenset[str] = field(default_factory=frozenset)
    trust_tier: str = "medium"
    definition_severity: Severity | None = None
    args_hash: str | None = None


@dataclass(frozen=True)
class Decision:
    """Outcome of a policy evaluation."""

    verdict: Literal["allow", "deny", "ask"]
    reason: str
    rule_id: str | None
    needs_inspection: bool = False
    would_deny: bool = False
    ask_not_implemented: bool = False
    should_quarantine: bool = False


@dataclass(frozen=True)
class Bucket:
    """Immutable token-bucket rate-limit state."""

    tokens: float
    last_ts: float


@dataclass(frozen=True)
class Counters:
    """Immutable snapshot of rate-limit, budget, and loop-detection state."""

    buckets: Mapping[str, Bucket] = field(default_factory=dict)
    run_calls: Mapping[str, int] = field(default_factory=dict)
    tool_calls: Mapping[str, int] = field(default_factory=dict)
    loop_timestamps: Mapping[str, tuple[float, ...]] = field(default_factory=dict)

    def get_bucket(self, key: str, *, burst: int, now: float) -> Bucket:
        """Return an existing bucket or a full initial bucket at ``now``."""
        existing = self.buckets.get(key)
        if existing is not None:
            return existing
        return Bucket(tokens=float(burst), last_ts=now)

    def with_bucket(self, key: str, bucket: Bucket) -> Counters:
        """Return a new Counters snapshot with ``key`` updated."""
        updated = dict(self.buckets)
        updated[key] = bucket
        return Counters(
            buckets=updated,
            run_calls=self.run_calls,
            tool_calls=self.tool_calls,
            loop_timestamps=self.loop_timestamps,
        )

    def get_run_count(self, key: str) -> int:
        """Return recorded call count for a run-budget key."""
        return self.run_calls.get(key, 0)

    def with_run_count(self, key: str, value: int) -> Counters:
        """Return updated Counters with incremented run budget count."""
        updated = dict(self.run_calls)
        updated[key] = value
        return Counters(
            buckets=self.buckets,
            run_calls=updated,
            tool_calls=self.tool_calls,
            loop_timestamps=self.loop_timestamps,
        )

    def get_tool_count(self, key: str) -> int:
        """Return recorded call count for a per-tool budget key."""
        return self.tool_calls.get(key, 0)

    def with_tool_count(self, key: str, value: int) -> Counters:
        """Return updated Counters with incremented per-tool count."""
        updated = dict(self.tool_calls)
        updated[key] = value
        return Counters(
            buckets=self.buckets,
            run_calls=self.run_calls,
            tool_calls=updated,
            loop_timestamps=self.loop_timestamps,
        )

    def get_loop_timestamps(self, key: str) -> tuple[float, ...]:
        """Return recorded call timestamps for a repeated-call loop key."""
        return self.loop_timestamps.get(key, ())

    def with_loop_timestamps(self, key: str, timestamps: tuple[float, ...]) -> Counters:
        """Return updated Counters with loop timestamps for ``key``."""
        updated = dict(self.loop_timestamps)
        updated[key] = timestamps
        return Counters(
            buckets=self.buckets,
            run_calls=self.run_calls,
            tool_calls=self.tool_calls,
            loop_timestamps=updated,
        )


@dataclass(frozen=True)
class PolicyMatch:
    """Match criteria for a policy, label, or rate-limit rule."""

    identity: str | None = None
    group: str | None = None
    role: str | None = None
    server: str | None = None
    tool: str | None = None
    tag: str | None = None
    trust_tier: str | None = None
    any: bool = False


@dataclass(frozen=True)
class PolicyWhen:
    """Condition evaluated against inspection and provenance facts."""

    definition_severity_gte: Severity | None = None
    argument_severity_gte: Severity | None = None
    result_severity_gte: Severity | None = None
    labels_all: tuple[str, ...] = ()
    labels_any: tuple[str, ...] = ()
    flow_match: bool | None = None
    min_binding: BindingLevel | None = None

    @property
    def requires_deep_path(self) -> bool:
        """Return True if evaluating this clause requires run provenance or body inspection."""
        return bool(
            self.labels_all
            or self.labels_any
            or self.flow_match is not None
            or self.argument_severity_gte is not None
        )


@dataclass(frozen=True)
class PolicyRule:
    """Ordered policy rule."""

    id: str
    match: PolicyMatch
    decision: Literal["allow", "deny", "ask", "quarantine"]
    when: PolicyWhen | None = None


@dataclass(frozen=True)
class LabelRule:
    """Result-labeling rule evaluated after an upstream tool call returns."""

    match: PolicyMatch
    add: tuple[str, ...] = ()
    when: PolicyWhen | None = None


@dataclass(frozen=True)
class LimitRule:
    """Rate, budget, and loop-detection limit rule."""

    id: str
    match: PolicyMatch
    calls_per_minute: int | None = None
    calls_per_run: int | None = None
    calls_per_tool: int | None = None
    loop_window_s: float | None = None
    loop_threshold: int | None = None

    @property
    def rate_per_s(self) -> float:
        """Sustained refill rate in tokens per second."""
        return (self.calls_per_minute or 0) / 60.0

    @property
    def burst(self) -> int:
        """Maximum token capacity."""
        return self.calls_per_minute or 0


@dataclass(frozen=True)
class Policy:
    """Compiled immutable policy object."""

    version: int
    policy_version: str
    default_decision: Literal["allow", "deny"] = "deny"
    tags: tuple[tuple[str, frozenset[str]], ...] = ()
    labels: tuple[LabelRule, ...] = ()
    rules: tuple[PolicyRule, ...] = ()
    limits: tuple[LimitRule, ...] = ()
    max_result_chars: int | None = None
    auto_tag_sinks: bool = True
