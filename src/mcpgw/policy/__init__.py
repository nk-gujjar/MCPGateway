"""mcpgw policy package: pure fast-path policy evaluation and YAML loader."""

from mcpgw.policy.engine import consume_limits, evaluate_fast, matches_rule, resolve_tags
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
    "bucket_take",
    "consume_limits",
    "evaluate_fast",
    "load_policy",
    "matches_rule",
    "parse_policy_text",
    "resolve_tags",
]
