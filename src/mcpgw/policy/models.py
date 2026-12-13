"""Pure data structures for policy evaluation and rate limiting."""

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
    """Immutable snapshot of per-identity rate-limit buckets."""

    buckets: Mapping[str, Bucket] = field(default_factory=dict)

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
        return Counters(buckets=updated)


@dataclass(frozen=True)
class PolicyMatch:
    """Match criteria for a policy, label, or rate-limit rule."""

    group: str | None = None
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
    """Rate-limit rule keyed by identity."""

    id: str
    match: PolicyMatch
    calls_per_minute: int

    @property
    def rate_per_s(self) -> float:
        """Sustained refill rate in tokens per second."""
        return self.calls_per_minute / 60.0

    @property
    def burst(self) -> int:
        """Maximum token capacity."""
        return self.calls_per_minute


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
