"""Identity, RunContext, and gateway-issued run-token data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class RunContext:
    """Execution context attached to each gateway operation."""

    request_id: str
    trace_id: str
    identity: str
    groups: frozenset[str]
    run_id: str | None
    binding: Literal["strong", "medium", "weak", "none"]
    roles: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class IdentityRecord:
    """Validated identity definition from gateway configuration or OAuth token."""

    id: str
    groups: frozenset[str]
    auth_type: Literal["stdio_config", "api_key", "oauth_jwt"]
    key_hash_hex: str | None = None
    roles: frozenset[str] = field(default_factory=frozenset)
    key_id: str | None = None
    secondary_key_hashes_hex: tuple[str, ...] = ()
    expires_at: str | None = None
    revoked: bool = False


@dataclass(frozen=True)
class RunTokenClaims:
    """Verified claims extracted from a gateway-issued run token."""

    run_id: str
    identity: str
    exp: int
    jti: str
