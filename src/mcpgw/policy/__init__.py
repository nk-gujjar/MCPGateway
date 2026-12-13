"""Policy loader and pure fast/deep evaluation engine."""

from mcpgw.policy.engine import (
    binding_gte,
    consume_limits,
    evaluate_deep,
    evaluate_fast,
    evaluate_registration_quarantine,
    matches_rule,
    matches_when,
    resolve_result_labels,
    resolve_tags,
)
from mcpgw.policy.loader import PolicyError, load_policy, parse_policy_text
from mcpgw.policy.models import (
    BindingLevel,
    Bucket,
    Counters,
    Decision,
    LabelRule,
    LimitRule,
    Operation,
    Policy,
    PolicyMatch,
    PolicyRule,
    PolicyWhen,
)
from mcpgw.policy.ratelimit import bucket_take

__all__ = [
    "BindingLevel",
    "Bucket",
    "Counters",
    "Decision",
    "LabelRule",
    "LimitRule",
    "Operation",
    "Policy",
    "PolicyError",
    "PolicyMatch",
    "PolicyRule",
    "PolicyWhen",
    "binding_gte",
    "bucket_take",
    "consume_limits",
    "evaluate_deep",
    "evaluate_fast",
    "evaluate_registration_quarantine",
    "load_policy",
    "matches_rule",
    "matches_when",
    "parse_policy_text",
    "resolve_result_labels",
    "resolve_tags",
]
