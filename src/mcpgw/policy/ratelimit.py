"""Pure token-bucket rate limiter."""

from __future__ import annotations

from mcpgw.policy.models import Bucket


def bucket_take(
    state: Bucket,
    now: float,
    rate_per_s: float,
    burst: int,
) -> tuple[Bucket, bool]:
    """Attempt to take 1 token from ``state`` at ``now`` without mutating ``state``."""
    effective_ts = max(state.last_ts, now)
    if burst <= 0:
        return Bucket(tokens=0.0, last_ts=effective_ts), False

    elapsed = max(0.0, now - state.last_ts)
    refilled = min(float(burst), state.tokens + elapsed * max(0.0, rate_per_s))
    if refilled >= 1.0:
        return Bucket(tokens=refilled - 1.0, last_ts=effective_ts), True
    return Bucket(tokens=refilled, last_ts=effective_ts), False
