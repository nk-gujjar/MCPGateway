"""Identity models, API key auth, OAuth 2.1 JWT verifier, and gateway run tokens."""

from mcpgw.identity.auth import (
    Authenticator,
    build_run_context,
    generate_api_key,
    hash_secret,
    normalize_key_hash,
    parse_api_key_token,
    verify_api_key_token,
)
from mcpgw.identity.models import IdentityRecord, RunContext, RunTokenClaims
from mcpgw.identity.oauth import OAuthVerifier
from mcpgw.identity.tokens import (
    JtiRevocationStore,
    MemoryJtiRevocationStore,
    issue_run_token,
    resolve_run_token_secret,
    verify_run_token,
)

__all__ = [
    "Authenticator",
    "IdentityRecord",
    "JtiRevocationStore",
    "MemoryJtiRevocationStore",
    "OAuthVerifier",
    "RunContext",
    "RunTokenClaims",
    "build_run_context",
    "generate_api_key",
    "hash_secret",
    "issue_run_token",
    "normalize_key_hash",
    "parse_api_key_token",
    "resolve_run_token_secret",
    "verify_api_key_token",
    "verify_run_token",
]
