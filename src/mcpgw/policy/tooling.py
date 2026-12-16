"""Pure policy linting, unit-test evaluation, audit-mode reporting, and simulation."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Literal, cast

from mcpgw.identity.models import RunContext
from mcpgw.inspect.models import Severity
from mcpgw.policy.engine import evaluate_deep, evaluate_fast, infer_sink_tags, resolve_tags
from mcpgw.policy.models import BindingLevel, Counters, Decision, Operation, Policy
from mcpgw.provenance.models import DeepFacts


@dataclass(frozen=True)
class LintFinding:
    """Single static analysis finding on a compiled Policy."""

    code: str
    severity: Literal["error", "warning", "info"]
    message: str


@dataclass(frozen=True)
class PolicyTestResult:
    """Outcome of one declarative policy test case."""

    name: str
    passed: bool
    expected_decision: str
    actual_decision: str
    expected_reason: str | None
    actual_reason: str
    rule_id: str | None


@dataclass(frozen=True)
class AuditReportSummary:
    """Summary of audit-mode ``would_deny`` events and optional policy simulation."""

    total_calls: int
    would_deny_count: int
    by_target: tuple[tuple[str, int], ...]
    by_reason: tuple[tuple[str, int], ...]
    simulated_changes: tuple[dict[str, Any], ...] = ()


def lint_policy(
    policy: Policy,
    *,
    known_tools: Sequence[tuple[str, str]] = (),
) -> list[LintFinding]:
    """Run static safety and hygiene checks against ``policy``."""
    findings: list[LintFinding] = []

    if policy.default_decision == "allow":
        findings.append(
            LintFinding(
                code="POL-LINT-01",
                severity="warning",
                message=(
                    "defaults.decision is 'allow'; prefer fail-closed 'deny' "
                    "with explicit allow rules."
                ),
            )
        )

    if not policy.auto_tag_sinks and not any("egress" in tags for _, tags in policy.tags):
        findings.append(
            LintFinding(
                code="POL-LINT-02",
                severity="warning",
                message=(
                    "auto_tag_sinks is disabled and no 'egress' tags are configured; "
                    "trifecta defense may be bypassed."
                ),
            )
        )

    saw_unconditional_any = False
    has_trifecta = False
    has_def_guard = False
    for rule in policy.rules:
        if saw_unconditional_any:
            findings.append(
                LintFinding(
                    code="POL-LINT-03",
                    severity="warning",
                    message=(
                        f"Rule '{rule.id}' is unreachable after an unconditional match.any rule."
                    ),
                )
            )
        if rule.match.any and rule.when is None:
            saw_unconditional_any = True
            if rule.decision == "allow":
                findings.append(
                    LintFinding(
                        code="POL-LINT-06",
                        severity="error",
                        message=(
                            f"Rule '{rule.id}' unconditionally allows all tools (match.any=true)."
                        ),
                    )
                )
        if rule.when is not None:
            if "private" in rule.when.labels_all and "untrusted" in rule.when.labels_all:
                has_trifecta = True
            if rule.when.definition_severity_gte is not None:
                has_def_guard = True

    if not has_trifecta:
        findings.append(
            LintFinding(
                code="POL-LINT-04",
                severity="warning",
                message=(
                    "No rule guards the lethal trifecta (when.labels_all: [private, untrusted])."
                ),
            )
        )

    if not has_def_guard:
        findings.append(
            LintFinding(
                code="POL-LINT-05",
                severity="warning",
                message=(
                    "No rule checks definition_severity_gte to block poisoned tool definitions."
                ),
            )
        )

    for server, tool in known_tools:
        target = f"{server}.{tool}"
        explicit = any(fnmatchcase(target, pat) for pat, _ in policy.tags)
        if not explicit:
            inferred = infer_sink_tags(tool)
            if inferred:
                tags_str = ", ".join(sorted(inferred))
                findings.append(
                    LintFinding(
                        code="POL-LINT-07",
                        severity="warning" if not policy.auto_tag_sinks else "info",
                        message=(
                            f"Tool '{target}' has no explicit tags in policy.tags but looks "
                            f"like a sink ({tags_str})."
                        ),
                    )
                )

    return findings


def evaluate_policy_case(
    policy: Policy,
    case: Mapping[str, Any],
    *,
    mode: Literal["off", "audit", "enforce"] = "enforce",
) -> PolicyTestResult:
    """Evaluate a single declarative test case against ``policy``."""
    name = str(case.get("name") or f"{case.get('server', '*')}.{case.get('tool', '*')}")
    identity = str(case.get("identity") or "test-user")
    groups = frozenset(str(g) for g in case.get("groups", ()))
    roles = frozenset(str(r) for r in case.get("roles", ()))
    raw_binding = str(case.get("binding") or "medium")
    binding: BindingLevel = (
        cast(BindingLevel, raw_binding)
        if raw_binding in ("strong", "medium", "weak", "none")
        else "medium"
    )
    server = str(case.get("server") or "fs")
    tool = str(case.get("tool") or "read_file")
    trust_tier = str(case.get("trust_tier") or "medium")
    explicit_tags = frozenset(str(t) for t in case.get("tags", ()))
    tags = explicit_tags | resolve_tags(policy, server, tool)

    def_sev_raw = case.get("definition_severity")
    def_sev: Severity | None = (
        def_sev_raw if def_sev_raw in ("low", "medium", "high", "critical") else None
    )
    arg_sev_raw = case.get("argument_severity")
    arg_sev: Severity | None = (
        arg_sev_raw if arg_sev_raw in ("low", "medium", "high", "critical") else None
    )

    ctx = RunContext(
        request_id="policy-test",
        trace_id="policy-test",
        identity=identity,
        groups=groups,
        roles=roles,
        run_id=str(case.get("run_id") or "test-run"),
        binding=binding,
    )
    op = Operation(
        method=str(case.get("method") or "tools/call"),
        server=server,
        tool=tool,
        tags=tags,
        trust_tier=trust_tier,
        definition_severity=def_sev,
    )

    fast_dec = evaluate_fast(policy, ctx, op, Counters(), mode=mode, now=1.0)
    final_dec: Decision = fast_dec
    has_deep_inputs = bool(
        case.get("labels") or case.get("flow_match") is not None or arg_sev is not None
    )
    if fast_dec.needs_inspection or (fast_dec.verdict == "allow" and has_deep_inputs):
        facts = DeepFacts(
            run_labels=frozenset(str(lbl) for lbl in case.get("labels", ())),
            flow_match=bool(case.get("flow_match", False)),
            argument_severity=arg_sev,
            definition_severity=def_sev,
            binding=binding,
        )
        final_dec = evaluate_deep(policy, ctx, op, facts, mode=mode)

    expected_decision = str(case.get("expected_decision") or "allow")
    expected_reason_raw = case.get("expected_reason")
    expected_reason = str(expected_reason_raw) if expected_reason_raw is not None else None

    passed = final_dec.verdict == expected_decision and (
        expected_reason is None or final_dec.reason == expected_reason
    )
    return PolicyTestResult(
        name=name,
        passed=passed,
        expected_decision=expected_decision,
        actual_decision=final_dec.verdict,
        expected_reason=expected_reason,
        actual_reason=final_dec.reason,
        rule_id=final_dec.rule_id,
    )


def summarize_audit_evidence(
    rows: Sequence[Mapping[str, Any]],
    *,
    policy: Policy | None = None,
) -> AuditReportSummary:
    """Summarize ``would_deny`` calls and optionally simulate a candidate policy."""
    call_rows = [r for r in rows if r.get("kind") == "call"]
    would_deny_rows = [r for r in call_rows if bool(r.get("would_deny"))]

    by_target: Counter[str] = Counter()
    by_reason: Counter[str] = Counter()
    for row in would_deny_rows:
        srv = row.get("server") or "-"
        tl = row.get("tool") or "-"
        by_target[f"{srv}.{tl}"] += 1
        by_reason[str(row.get("reason") or "unknown")] += 1

    sim_changes: list[dict[str, Any]] = []
    if policy is not None:
        for row in call_rows:
            srv = str(row.get("server") or "")
            tl = str(row.get("tool") or "")
            if not srv or not tl:
                continue
            ident = str(row.get("identity") or "anonymous")
            binding_raw = str(row.get("binding") or "weak")
            binding: BindingLevel = (
                cast(BindingLevel, binding_raw)
                if binding_raw in ("strong", "medium", "weak", "none")
                else "weak"
            )
            ctx = RunContext(
                request_id=str(row.get("request_id") or "sim"),
                trace_id="sim",
                identity=ident,
                groups=frozenset(),
                run_id=str(row.get("run_id") or ident),
                binding=binding,
            )
            op = Operation(
                method="tools/call",
                server=srv,
                tool=tl,
                tags=resolve_tags(policy, srv, tl),
            )
            dec = evaluate_fast(policy, ctx, op, Counters(), mode="enforce")
            if dec.needs_inspection:
                raw_labels = row.get("labels") or ()
                labels_set = frozenset(str(x) for x in raw_labels)
                facts = DeepFacts(run_labels=labels_set, binding=binding)
                dec = evaluate_deep(policy, ctx, op, facts, mode="enforce")
            prev_decision = str(row.get("decision") or "allow")
            if dec.verdict != prev_decision:
                sim_changes.append(
                    {
                        "seq": row.get("seq"),
                        "target": f"{srv}.{tl}",
                        "identity": ident,
                        "previous_decision": prev_decision,
                        "simulated_decision": dec.verdict,
                        "simulated_reason": dec.reason,
                        "rule_id": dec.rule_id,
                    }
                )

    return AuditReportSummary(
        total_calls=len(call_rows),
        would_deny_count=len(would_deny_rows),
        by_target=tuple(by_target.most_common(25)),
        by_reason=tuple(by_reason.most_common(25)),
        simulated_changes=tuple(sim_changes),
    )
