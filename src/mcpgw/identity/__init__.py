"""mcpgw identity package: RunContext, identity records, and API key auth."""

from mcpgw.identity.auth import (
    Authenticator,
    build_run_context,
    generate_api_key,
    hash_secret,
    normalize_key_hash,
    parse_api_key_token,
    verify_api_key_token,
)
from mcpgw.identity.models import IdentityRecord, RunContext

__all__ = [
    "Authenticator",
    "IdentityRecord",
    "RunContext",
    "build_run_context",
    "generate_api_key",
    "hash_secret",
    "normalize_key_hash",
    "parse_api_key_token",
    "verify_api_key_token",
]
