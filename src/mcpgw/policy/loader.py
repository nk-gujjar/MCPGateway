"""YAML policy schema validation (with line numbers) and canonical versioning."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from mcpgw.inspect.models import Severity
from mcpgw.policy.models import (
    BindingLevel,
    LabelRule,
    LimitRule,
    Policy,
    PolicyMatch,
    PolicyRule,
    PolicyWhen,
)


class PolicyError(ValueError):
    """Raised when a policy YAML file is invalid."""


class DefaultsModel(BaseModel):
    """Policy defaults block."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["allow", "deny"] = "deny"
    max_result_chars: int | None = Field(default=None, gt=0)
    auto_tag_sinks: bool = True


class PolicyMatchModel(BaseModel):
    """Rule match block."""

    model_config = ConfigDict(extra="forbid")

    identity: str | None = None
    group: str | None = None
    role: str | None = None
    server: str | None = None
    tool: str | None = None
    tag: str | None = None
    trust_tier: Literal["high", "medium", "low"] | None = None
    any: bool = False

    @model_validator(mode="after")
    def _require_at_least_one_key(self) -> PolicyMatchModel:
        if (
            self.identity is None
            and self.group is None
            and self.role is None
            and self.server is None
            and self.tool is None
            and self.tag is None
            and self.trust_tier is None
            and not self.any
        ):
            raise ValueError("match block must specify at least one condition or any: true")
        return self

    def to_match(self) -> PolicyMatch:
        """Convert to immutable PolicyMatch dataclass."""
        return PolicyMatch(
            identity=self.identity,
            group=self.group,
            role=self.role,
            server=self.server,
            tool=self.tool,
            tag=self.tag,
            trust_tier=self.trust_tier,
            any=self.any,
        )


class PolicyWhenModel(BaseModel):
    """Conditional clause evaluated against inspector or provenance attributes."""

    model_config = ConfigDict(extra="forbid")

    definition_severity_gte: Severity | None = None
    argument_severity_gte: Severity | None = None
    result_severity_gte: Severity | None = None
    labels_all: list[str] = Field(default_factory=list)
    labels_any: list[str] = Field(default_factory=list)
    flow_match: bool | None = None
    min_binding: BindingLevel | None = None

    def to_when(self) -> PolicyWhen:
        """Convert to immutable PolicyWhen dataclass."""
        return PolicyWhen(
            definition_severity_gte=self.definition_severity_gte,
            argument_severity_gte=self.argument_severity_gte,
            result_severity_gte=self.result_severity_gte,
            labels_all=tuple(self.labels_all),
            labels_any=tuple(self.labels_any),
            flow_match=self.flow_match,
            min_binding=self.min_binding,
        )


class PolicyRuleModel(BaseModel):
    """Single policy rule in policy.yaml."""

    model_config = ConfigDict(extra="forbid")

    id: str
    match: PolicyMatchModel
    when: PolicyWhenModel | None = None
    decision: Literal["allow", "deny", "ask", "quarantine"]


class LimitRuleModel(BaseModel):
    """Rate/budget/loop limit rule in policy.yaml."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    match: PolicyMatchModel
    calls_per_minute: int | None = Field(default=None, gt=0)
    calls_per_run: int | None = Field(default=None, gt=0)
    calls_per_tool: int | None = Field(default=None, gt=0)
    loop_window_s: float | None = Field(default=None, gt=0)
    loop_threshold: int | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _validate_limits_present(self) -> LimitRuleModel:
        if (self.loop_window_s is None) != (self.loop_threshold is None):
            raise ValueError("loop_window_s and loop_threshold must be specified together")
        if (
            self.calls_per_minute is None
            and self.calls_per_run is None
            and self.calls_per_tool is None
            and self.loop_threshold is None
        ):
            raise ValueError(
                "limit block must set at least one of calls_per_minute, calls_per_run, "
                "calls_per_tool, or loop_window_s/loop_threshold"
            )
        return self


class LabelRuleModel(BaseModel):
    """Result labeling rule in policy.yaml."""

    model_config = ConfigDict(extra="forbid")

    match: PolicyMatchModel
    when: PolicyWhenModel | None = None
    add: list[str] = Field(default_factory=list)


class PolicyFileModel(BaseModel):
    """Top-level policy.yaml schema."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    defaults: DefaultsModel = Field(default_factory=DefaultsModel)
    tags: dict[str, list[str]] = Field(default_factory=dict)
    labels: list[LabelRuleModel] = Field(default_factory=list)
    rules: list[PolicyRuleModel] = Field(default_factory=list)
    limits: list[LimitRuleModel] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_rule_ids(self) -> PolicyFileModel:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"Duplicate policy rule id: '{rule.id}'")
            seen.add(rule.id)
        return self


def _canonical_policy_version(model: PolicyFileModel) -> str:
    canonical = json.dumps(
        model.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _locate_yaml_line(raw_text: str, loc: tuple[int | str, ...]) -> int | None:
    """Resolve a Pydantic error location tuple to a 1-based YAML line number."""
    try:
        node: yaml.Node | None = yaml.compose(raw_text)
    except yaml.YAMLError:
        return None
    if node is None:
        return None

    cur: yaml.Node = node
    for part in loc:
        if isinstance(cur, yaml.MappingNode) and isinstance(part, str):
            matched: yaml.Node | None = None
            for k_node, v_node in cur.value:
                if getattr(k_node, "value", None) == part:
                    matched = v_node
                    break
            if matched is None:
                return cur.start_mark.line + 1
            cur = matched
        elif isinstance(cur, yaml.SequenceNode) and isinstance(part, int):
            if 0 <= part < len(cur.value):
                cur = cur.value[part]
            else:
                return cur.start_mark.line + 1
        else:
            break
    return cur.start_mark.line + 1


def parse_policy_text(raw_text: str, *, source_name: str = "<policy>") -> Policy:
    """Parse and validate policy YAML text into an immutable Policy."""
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_hint = f" (line {mark.line + 1})" if mark is not None else ""
        raise PolicyError(f"Invalid YAML in {source_name}{line_hint}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"Policy in {source_name} (line 1) must be a YAML mapping.")

    try:
        model = PolicyFileModel.model_validate(data)
    except ValidationError as exc:
        details: list[str] = []
        for err in exc.errors():
            loc = tuple(err.get("loc", ()))
            line = _locate_yaml_line(raw_text, loc)
            line_prefix = f"line {line}: " if line is not None else ""
            loc_str = ".".join(str(p) for p in loc) if loc else "<root>"
            details.append(f"{line_prefix}{loc_str}: {err['msg']}")
        raise PolicyError(f"Invalid policy in {source_name}: {'; '.join(details)}") from exc

    rules = tuple(
        PolicyRule(
            id=r.id,
            match=r.match.to_match(),
            decision=r.decision,
            when=r.when.to_when() if r.when is not None else None,
        )
        for r in model.rules
    )
    labels = tuple(
        LabelRule(
            match=lbl.match.to_match(),
            add=tuple(lbl.add),
            when=lbl.when.to_when() if lbl.when is not None else None,
        )
        for lbl in model.labels
    )
    tags = tuple((pattern, frozenset(tag_list)) for pattern, tag_list in model.tags.items())
    limits = tuple(
        LimitRule(
            id=lim.id or f"limit-{idx}",
            match=lim.match.to_match(),
            calls_per_minute=lim.calls_per_minute,
            calls_per_run=lim.calls_per_run,
            calls_per_tool=lim.calls_per_tool,
            loop_window_s=lim.loop_window_s,
            loop_threshold=lim.loop_threshold,
        )
        for idx, lim in enumerate(model.limits)
    )

    return Policy(
        version=model.version,
        policy_version=_canonical_policy_version(model),
        default_decision=model.defaults.decision,
        tags=tags,
        labels=labels,
        rules=rules,
        limits=limits,
        max_result_chars=model.defaults.max_result_chars,
        auto_tag_sinks=model.defaults.auto_tag_sinks,
    )


def load_policy(path: Path) -> Policy:
    """Load and validate a policy YAML file from disk."""
    if not path.is_file():
        raise PolicyError(f"Policy file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Failed to read policy file {path}: {exc}") from exc
    return parse_policy_text(raw_text, source_name=str(path))
