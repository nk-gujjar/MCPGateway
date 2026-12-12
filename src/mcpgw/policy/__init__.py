"""mcpgw policy package: pure fast-path policy evaluation and YAML loader."""

from mcpgw.policy.engine import (
    consume_limits,
    evaluate_fast,
    evaluate_registration_quarantine,
    matches_rule,
    matches_when,
    resolve_tags,
)
from mcpgw.policy.loader import PolicyError, load_policy, parse_policy_text
from mcpgw.policy.models import (
    Bucket,
    Counters,
    Decision,
    LimitRule,
    Operation,
    Policy,
    PolicyMatch,
    PolicyRule,
    PolicyWhen,
)
from mcpgw.policy.ratelimit import bucket_take

__all__ = [
    "Bucket",
    "Counters",
    "Decision",
    "LimitRule",
    "Operation",
    "Policy",
    "PolicyError",
    "PolicyMatch",
    "PolicyRule",
    "PolicyWhen",
    "bucket_take",
    "consume_limits",
    "evaluate_fast",
    "evaluate_registration_quarantine",
    "load_policy",
    "matches_rule",
    "matches_when",
    "parse_policy_text",
    "resolve_tags",
]
