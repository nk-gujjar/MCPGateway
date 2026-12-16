"""Pure fast-path and deep-path policy evaluation engines."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Literal

from mcpgw.identity.models import RunContext
from mcpgw.inspect.models import Severity, severity_gte
from mcpgw.policy.models import (
    BindingLevel,
    Counters,
    Decision,
    Operation,
    Policy,
    PolicyMatch,
    PolicyRule,
    PolicyWhen,
)
from mcpgw.policy.ratelimit import bucket_take
from mcpgw.provenance.models import DeepFacts

_SINK_TAGS = frozenset({"egress", "write", "execute", "destructive"})
_BINDING_ORDER: dict[str, int] = {"none": 0, "weak": 1, "medium": 2, "strong": 3}

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_EGRESS_TOKENS = frozenset(
    {
        "send",
        "email",
        "mail",
        "post",
        "http",
        "https",
        "webhook",
        "upload",
        "export",
        "publish",
        "notify",
        "slack",
        "discord",
        "fetch",
        "curl",
        "exfil",
        "broadcast",
        "forward",
        "submit",
        "transfer",
    }
)
_WRITE_TOKENS = frozenset(
    {
        "write",
        "edit",
        "update",
        "create",
        "patch",
        "append",
        "put",
        "save",
        "insert",
        "upsert",
        "modify",
        "commit",
        "push",
        "merge",
    }
)
_DESTRUCTIVE_TOKENS = frozenset(
    {"delete", "remove", "drop", "destroy", "rm", "purge", "truncate", "wipe", "unlink", "kill"}
)
_EXECUTE_TOKENS = frozenset({"exec", "execute", "run", "shell", "bash", "cmd", "eval", "spawn"})


def infer_sink_tags(tool: str) -> frozenset[str]:
    """Infer conservative sink tags from an untagged tool's name."""
    parts = [p for p in _TOKEN_SPLIT_RE.split(tool.lower()) if p]
    if not parts:
        return frozenset()
    token_set = set(parts)
    inferred: set[str] = set()
    if token_set & _EGRESS_TOKENS:
        inferred.add("egress")
    if token_set & _WRITE_TOKENS:
        inferred.add("write")
    if token_set & _DESTRUCTIVE_TOKENS:
        inferred.add("destructive")
    if token_set & _EXECUTE_TOKENS:
        inferred.add("execute")
    return frozenset(inferred)


def binding_gte(actual: BindingLevel, required: BindingLevel) -> bool:
    """Return True iff ``actual`` binding strength is at least ``required``."""
    return _BINDING_ORDER.get(actual, 0) >= _BINDING_ORDER.get(required, 0)


def resolve_tags(policy: Policy, server: str, tool: str) -> frozenset[str]:
    """Compute policy tags for ``server.tool``, applying auto-sink fallback for untagged tools."""
    target = f"{server}.{tool}"
    matched: set[str] = set()
    for pattern, tag_set in policy.tags:
        if fnmatchcase(target, pattern):
            matched.update(tag_set)
    if not matched and policy.auto_tag_sinks:
        matched.update(infer_sink_tags(tool))
    return frozenset(matched)


def matches_rule(match: PolicyMatch, ctx: RunContext, op: Operation) -> bool:
    """Return True iff every specified field in ``match`` matches ``ctx`` and ``op``."""
    if match.identity is not None and not fnmatchcase(ctx.identity, match.identity):
        return False
    if match.group is not None and match.group not in ctx.groups:
        return False
    if match.role is not None and match.role not in ctx.roles:
        return False
    if match.server is not None and not fnmatchcase(op.server, match.server):
        return False
    if match.tool is not None and not fnmatchcase(op.tool, match.tool):
        return False
    if match.tag is not None and match.tag not in op.tags:
        return False
    return not (match.trust_tier is not None and op.trust_tier != match.trust_tier)


def matches_when(
    when: PolicyWhen | None,
    op: Operation,
    *,
    ctx: RunContext | None = None,
    facts: DeepFacts | None = None,
) -> bool:
    """Return True iff ``when`` conditions hold for ``op`` (and optional ``facts``)."""
    if when is None:
        return True
    if when.definition_severity_gte is not None:
        def_sev = (
            facts.definition_severity
            if facts is not None and facts.definition_severity is not None
            else op.definition_severity
        )
        if not severity_gte(def_sev, when.definition_severity_gte):
            return False
    if when.min_binding is not None:
        effective_binding: BindingLevel = (
            facts.binding
            if facts is not None and facts.binding != "none"
            else (ctx.binding if ctx is not None else "none")
        )
        if not binding_gte(effective_binding, when.min_binding):
            return False
    if when.argument_severity_gte is not None:
        arg_sev = facts.argument_severity if facts is not None else None
        if not severity_gte(arg_sev, when.argument_severity_gte):
            return False
    if when.labels_all:
        present = facts.run_labels if facts is not None else frozenset()
        if not all(lbl in present for lbl in when.labels_all):
            return False
    if when.labels_any:
        present = facts.run_labels if facts is not None else frozenset()
        if not any(lbl in present for lbl in when.labels_any):
            return False
    if when.flow_match is not None:
        actual_flow = facts.flow_match if facts is not None else False
        if actual_flow != when.flow_match:
            return False
    return True


def resolve_result_labels(
    policy: Policy,
    ctx: RunContext,
    op: Operation,
    *,
    result_severity: Severity | None = None,
) -> frozenset[str]:
    """Compute provenance labels added by a tool result using pure ``policy.labels`` rules."""
    added: set[str] = set()
    for lbl_rule in policy.labels:
        if not matches_rule(lbl_rule.match, ctx, op):
            continue
        if (
            lbl_rule.when is not None
            and lbl_rule.when.result_severity_gte is not None
            and not severity_gte(result_severity, lbl_rule.when.result_severity_gte)
        ):
            continue
        if (
            lbl_rule.when is not None
            and lbl_rule.when.min_binding is not None
            and not binding_gte(ctx.binding, lbl_rule.when.min_binding)
        ):
            continue
        for label_tmpl in lbl_rule.add:
            expanded = label_tmpl.replace("{server}", op.server).strip()
            if expanded:
                added.add(expanded)
    return frozenset(added)


def _limit_bucket_key(identity: str, limit_id: str) -> str:
    return f"{identity}:{limit_id}"


def _run_budget_key(ctx: RunContext, limit_id: str) -> str:
    return f"{limit_id}:{ctx.run_id or ctx.identity}"


def _tool_budget_key(ctx: RunContext, op: Operation, limit_id: str) -> str:
    return f"{limit_id}:{ctx.run_id or ctx.identity}:{op.server}:{op.tool}"


def _loop_key(ctx: RunContext, op: Operation, limit_id: str) -> str:
    return f"{limit_id}:{ctx.run_id or ctx.identity}:{op.server}:{op.tool}:{op.args_hash or ''}"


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
            and matches_when(rule.when, op, ctx=dummy_ctx)
            and rule.decision in ("quarantine", "deny")
        ):
            return True, rule.id
    return False, None


def _reason_for_matched_rule(rule: PolicyRule) -> str:
    if rule.decision == "allow":
        return "allow.rule"
    if rule.decision == "quarantine":
        return "deny.quarantined"
    if rule.decision == "ask":
        if rule.when is not None and rule.when.flow_match is True:
            return "ask.flow"
        return "ask.rule"
    if rule.when is not None:
        if "private" in rule.when.labels_all and "untrusted" in rule.when.labels_all:
            return "deny.trifecta"
        if rule.when.flow_match is True:
            return "deny.direct_flow"
    return "deny.rule"


def _finalize_decision(
    *,
    raw_verdict: Literal["allow", "deny", "ask", "quarantine"],
    raw_reason: str,
    matched_rule_id: str | None,
    should_quarantine: bool,
    needs_inspection: bool,
    mode: Literal["off", "audit", "enforce"],
) -> Decision:
    if raw_verdict == "allow":
        return Decision(
            verdict="allow",
            reason=raw_reason,
            rule_id=matched_rule_id,
            needs_inspection=needs_inspection,
        )

    if mode == "audit":
        return Decision(
            verdict="allow",
            reason="allow.audit",
            rule_id=matched_rule_id,
            needs_inspection=needs_inspection,
            would_deny=True,
            ask_not_implemented=(raw_verdict == "ask"),
            should_quarantine=should_quarantine,
        )

    if raw_verdict == "ask":
        return Decision(
            verdict="ask",
            reason=raw_reason,
            rule_id=matched_rule_id,
            needs_inspection=needs_inspection,
            ask_not_implemented=False,
        )

    return Decision(
        verdict="deny",
        reason=raw_reason,
        rule_id=matched_rule_id,
        needs_inspection=needs_inspection,
        should_quarantine=should_quarantine,
    )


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
            limit_reason: str | None = None
            if limit.calls_per_minute is not None:
                key = _limit_bucket_key(ctx.identity, limit.id)
                state = counters.get_bucket(key, burst=limit.burst, now=now)
                _, allowed = bucket_take(
                    state,
                    now=now,
                    rate_per_s=limit.rate_per_s,
                    burst=limit.burst,
                )
                if not allowed:
                    limit_reason = "deny.rate_limit"

            if limit_reason is None and limit.calls_per_run is not None:
                run_key = _run_budget_key(ctx, limit.id)
                if counters.get_run_count(run_key) >= limit.calls_per_run:
                    limit_reason = "deny.budget"

            if limit_reason is None and limit.calls_per_tool is not None:
                tool_key = _tool_budget_key(ctx, op, limit.id)
                if counters.get_tool_count(tool_key) >= limit.calls_per_tool:
                    limit_reason = "deny.budget"

            if (
                limit_reason is None
                and limit.loop_threshold is not None
                and limit.loop_window_s is not None
                and op.args_hash is not None
            ):
                l_key = _loop_key(ctx, op, limit.id)
                cutoff = now - limit.loop_window_s
                recent = tuple(ts for ts in counters.get_loop_timestamps(l_key) if ts >= cutoff)
                if len(recent) >= limit.loop_threshold:
                    limit_reason = "deny.loop"

            if limit_reason is not None:
                if mode == "audit":
                    return Decision(
                        verdict="allow",
                        reason="allow.audit",
                        rule_id=limit.id,
                        would_deny=True,
                    )
                return Decision(
                    verdict="deny",
                    reason=limit_reason,
                    rule_id=limit.id,
                )

    raw_verdict: Literal["allow", "deny", "ask", "quarantine"] = policy.default_decision
    raw_reason = "allow.rule" if raw_verdict == "allow" else "deny.default"
    matched_rule_id: str | None = None
    should_quarantine = False
    saw_deep_rule = False

    for rule in policy.rules:
        if not matches_rule(rule.match, ctx, op):
            continue
        if rule.when is not None and rule.when.requires_deep_path:
            # Deep rules (labels / flow_match / arg severity) wait for evaluate_deep.
            saw_deep_rule = True
            continue
        if matches_when(rule.when, op, ctx=ctx):
            matched_rule_id = rule.id
            raw_verdict = rule.decision
            raw_reason = _reason_for_matched_rule(rule)
            if rule.decision == "quarantine" or (
                rule.decision == "deny"
                and rule.when is not None
                and rule.when.definition_severity_gte is not None
            ):
                should_quarantine = True
            break

    is_sink = bool(op.tags & _SINK_TAGS)
    needs_inspection = (
        raw_verdict == "allow"
        and op.method == "tools/call"
        and (saw_deep_rule or is_sink or op.definition_severity is not None)
    )
    return _finalize_decision(
        raw_verdict=raw_verdict,
        raw_reason=raw_reason,
        matched_rule_id=matched_rule_id,
        should_quarantine=should_quarantine,
        needs_inspection=needs_inspection,
        mode=mode,
    )


def evaluate_deep(
    policy: Policy,
    ctx: RunContext,
    op: Operation,
    facts: DeepFacts,
    *,
    mode: Literal["off", "audit", "enforce"] = "enforce",
) -> Decision:
    """Evaluate ordered rules against provenance labels, flow checks, and arg findings."""
    if mode == "off":
        return Decision(verdict="allow", reason="allow.off", rule_id=None)

    raw_verdict: Literal["allow", "deny", "ask", "quarantine"] = policy.default_decision
    raw_reason = "allow.rule" if raw_verdict == "allow" else "deny.default"
    matched_rule_id: str | None = None
    should_quarantine = False

    for rule in policy.rules:
        if matches_rule(rule.match, ctx, op) and matches_when(rule.when, op, ctx=ctx, facts=facts):
            matched_rule_id = rule.id
            raw_verdict = rule.decision
            raw_reason = _reason_for_matched_rule(rule)
            if rule.decision == "quarantine" or (
                rule.decision == "deny"
                and rule.when is not None
                and rule.when.definition_severity_gte is not None
            ):
                should_quarantine = True
            break

    return _finalize_decision(
        raw_verdict=raw_verdict,
        raw_reason=raw_reason,
        matched_rule_id=matched_rule_id,
        should_quarantine=should_quarantine,
        needs_inspection=False,
        mode=mode,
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
        if limit.calls_per_minute is not None:
            key = _limit_bucket_key(ctx.identity, limit.id)
            state = updated.get_bucket(key, burst=limit.burst, now=now)
            next_state, _ = bucket_take(
                state,
                now=now,
                rate_per_s=limit.rate_per_s,
                burst=limit.burst,
            )
            updated = updated.with_bucket(key, next_state)
        if limit.calls_per_run is not None:
            run_key = _run_budget_key(ctx, limit.id)
            updated = updated.with_run_count(run_key, updated.get_run_count(run_key) + 1)
        if limit.calls_per_tool is not None:
            tool_key = _tool_budget_key(ctx, op, limit.id)
            updated = updated.with_tool_count(tool_key, updated.get_tool_count(tool_key) + 1)
        if (
            limit.loop_threshold is not None
            and limit.loop_window_s is not None
            and op.args_hash is not None
        ):
            l_key = _loop_key(ctx, op, limit.id)
            cutoff = now - limit.loop_window_s
            pruned = tuple(ts for ts in updated.get_loop_timestamps(l_key) if ts >= cutoff)
            updated = updated.with_loop_timestamps(l_key, (*pruned, now))
    return updated
