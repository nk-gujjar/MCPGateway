"""Pure fast-path policy evaluation engine."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Literal

from mcpgw.identity.models import RunContext
from mcpgw.inspect.models import Severity, severity_gte
from mcpgw.policy.models import (
    Counters,
    Decision,
    Operation,
    Policy,
    PolicyMatch,
    PolicyWhen,
)
from mcpgw.policy.ratelimit import bucket_take


def resolve_tags(policy: Policy, server: str, tool: str) -> frozenset[str]:
    """Compute policy tags for ``server.tool`` based on configured glob patterns."""
    target = f"{server}.{tool}"
    matched: set[str] = set()
    for pattern, tag_set in policy.tags:
        if fnmatchcase(target, pattern):
            matched.update(tag_set)
    return frozenset(matched)


def matches_rule(match: PolicyMatch, ctx: RunContext, op: Operation) -> bool:
    """Return True iff every specified field in ``match`` matches ``ctx`` and ``op``."""
    if match.group is not None and match.group not in ctx.groups:
        return False
    if match.server is not None and not fnmatchcase(op.server, match.server):
        return False
    if match.tool is not None and not fnmatchcase(op.tool, match.tool):
        return False
    if match.tag is not None and match.tag not in op.tags:
        return False
    return not (match.trust_tier is not None and op.trust_tier != match.trust_tier)


def matches_when(when: PolicyWhen | None, op: Operation) -> bool:
    """Return True iff ``when`` conditions hold for ``op``."""
    if when is None:
        return True
    if when.definition_severity_gte is not None:
        return severity_gte(op.definition_severity, when.definition_severity_gte)
    return True


def _limit_bucket_key(identity: str, limit_id: str) -> str:
    return f"{identity}:{limit_id}"


def evaluate_registration_quarantine(
    policy: Policy,
    *,
    server: str,
    tool: str,
    trust_tier: str,
    definition_severity: Severity | None,
) -> tuple[bool, str | None]:
    """Check whether any policy rule quarantines/denies a tool based on definition severity."""
    if definition_severity is None:
        return False, None
    tags = resolve_tags(policy, server, tool)
    op = Operation(
        method="tools/register",
        server=server,
        tool=tool,
        tags=tags,
        trust_tier=trust_tier,
        definition_severity=definition_severity,
    )
    dummy_ctx = RunContext(
        request_id="reg",
        trace_id="reg",
        identity="__registration__",
        groups=frozenset(),
        run_id=None,
        binding="none",
    )
    for rule in policy.rules:
        if rule.when is None or rule.when.definition_severity_gte is None:
            continue
        if rule.match.group is not None:
            continue
        if (
            matches_rule(rule.match, dummy_ctx, op)
            and matches_when(rule.when, op)
            and rule.decision in ("quarantine", "deny")
        ):
            return True, rule.id
    return False, None


def evaluate_fast(
    policy: Policy,
    ctx: RunContext,
    op: Operation,
    counters: Counters | None = None,
    *,
    mode: Literal["off", "audit", "enforce"] = "enforce",
    now: float = 0.0,
) -> Decision:
    """Evaluate fast-path policy and rate limits purely with zero I/O or mutation."""
    if mode == "off":
        return Decision(verdict="allow", reason="allow.off", rule_id=None)

    if op.method == "tools/call" and counters is not None:
        for limit in policy.limits:
            if not matches_rule(limit.match, ctx, op):
                continue
            key = _limit_bucket_key(ctx.identity, limit.id)
            state = counters.get_bucket(key, burst=limit.burst, now=now)
            _, allowed = bucket_take(
                state,
                now=now,
                rate_per_s=limit.rate_per_s,
                burst=limit.burst,
            )
            if not allowed:
                if mode == "audit":
                    return Decision(
                        verdict="allow",
                        reason="allow.audit",
                        rule_id=limit.id,
                        would_deny=True,
                    )
                return Decision(
                    verdict="deny",
                    reason="deny.rate_limit",
                    rule_id=limit.id,
                )

    raw_verdict: Literal["allow", "deny", "ask", "quarantine"] = policy.default_decision
    raw_reason = "allow.rule" if raw_verdict == "allow" else "deny.default"
    matched_rule_id: str | None = None
    should_quarantine = False

    for rule in policy.rules:
        if matches_rule(rule.match, ctx, op) and matches_when(rule.when, op):
            matched_rule_id = rule.id
            raw_verdict = rule.decision
            if raw_verdict == "allow":
                raw_reason = "allow.rule"
            elif raw_verdict == "ask":
                raw_reason = "ask.rule"
            elif raw_verdict == "quarantine":
                raw_reason = "deny.quarantined"
                should_quarantine = True
            else:
                raw_reason = "deny.rule"
                if rule.when is not None and rule.when.definition_severity_gte is not None:
                    should_quarantine = True
            break

    if raw_verdict == "allow":
        return Decision(verdict="allow", reason=raw_reason, rule_id=matched_rule_id)

    if mode == "audit":
        return Decision(
            verdict="allow",
            reason="allow.audit",
            rule_id=matched_rule_id,
            would_deny=True,
            ask_not_implemented=(raw_verdict == "ask"),
            should_quarantine=should_quarantine,
        )

    if raw_verdict == "ask":
        return Decision(
            verdict="deny",
            reason="ask.rule",
            rule_id=matched_rule_id,
            ask_not_implemented=True,
        )

    return Decision(
        verdict="deny",
        reason=raw_reason,
        rule_id=matched_rule_id,
        should_quarantine=should_quarantine,
    )


def consume_limits(
    policy: Policy,
    ctx: RunContext,
    op: Operation,
    counters: Counters,
    *,
    now: float,
) -> Counters:
    """Return updated Counters after consuming tokens for matching rate limits."""
    if op.method != "tools/call":
        return counters
    updated = counters
    for limit in policy.limits:
        if not matches_rule(limit.match, ctx, op):
            continue
        key = _limit_bucket_key(ctx.identity, limit.id)
        state = updated.get_bucket(key, burst=limit.burst, now=now)
        next_state, _ = bucket_take(
            state,
            now=now,
            rate_per_s=limit.rate_per_s,
            burst=limit.burst,
        )
        updated = updated.with_bucket(key, next_state)
    return updated
