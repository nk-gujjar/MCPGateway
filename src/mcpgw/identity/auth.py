"""API key generation, constant-time verification, and RunContext construction."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from mcpgw.identity.models import IdentityRecord, RunContext
from mcpgw.identity.oauth import OAuthVerifier

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_API_KEY_PREFIX = "mcpgw_"


def hash_secret(secret: str) -> str:
    """Return the stored ``sha256:<hex>`` digest for an API key secret."""
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def normalize_key_hash(raw: str) -> str:
    """Normalize a ``sha256:<hex>`` or bare 64-hex digest string to lowercase hex."""
    stripped = raw.strip()
    if stripped.lower().startswith("sha256:"):
        stripped = stripped.split(":", 1)[1]
    lowered = stripped.lower()
    if not _HEX64.match(lowered):
        raise ValueError("key_hash must be 'sha256:<64 hex chars>' or 64 hex chars")
    return lowered


def generate_api_key(identity_id: str) -> tuple[str, str]:
    """Generate a one-time ``mcpgw_<id>_<secret>`` API key and its ``sha256:<hex>`` hash."""
    clean_id = identity_id.strip()
    if not clean_id:
        raise ValueError("identity_id must not be empty")
    # Hex secret contains no underscores, so parsing with rsplit("_", 1) is unambiguous.
    secret = secrets.token_hex(24)
    full_key = f"{_API_KEY_PREFIX}{clean_id}_{secret}"
    return full_key, hash_secret(secret)


def verify_api_key_token(token: str, expected_id: str, stored_hash_hex: str) -> bool:
    """Verify a raw ``mcpgw_<id>_<secret>`` token in constant time."""
    parsed = parse_api_key_token(token)
    if parsed is None:
        return False
    token_id, secret = parsed
    if not hmac.compare_digest(token_id, expected_id):
        return False
    computed_hex = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hmac.compare_digest(computed_hex, stored_hash_hex)


def parse_api_key_token(token: str) -> tuple[str, str] | None:
    """Parse ``mcpgw_<id>_<secret>`` without revealing token contents on failure."""
    if not token.startswith(_API_KEY_PREFIX):
        return None
    rest = token[len(_API_KEY_PREFIX) :]
    if "_" not in rest:
        return None
    key_id, secret = rest.rsplit("_", 1)
    if not key_id or not secret:
        return None
    return key_id, secret


class Authenticator:
    """Resolves caller identities for stdio and HTTP transports."""

    def __init__(
        self,
        identities: Sequence[Any],
        *,
        oauth: OAuthVerifier | None = None,
    ) -> None:
        self._api_keys: dict[str, IdentityRecord] = {}
        self._stdio_identity: IdentityRecord | None = None
        self._oauth = oauth

        for entry in identities:
            auth = entry.auth
            groups = frozenset(entry.groups)
            roles = frozenset(getattr(entry, "roles", ()) or ())
            if auth.type == "stdio_config":
                if self._stdio_identity is not None:
                    raise ValueError("At most one identity may use auth.type='stdio_config'")
                self._stdio_identity = IdentityRecord(
                    id=entry.id,
                    groups=groups,
                    roles=roles,
                    auth_type="stdio_config",
                )
            elif auth.type == "api_key":
                if entry.id in self._api_keys:
                    raise ValueError(f"Duplicate api_key identity id: '{entry.id}'")
                sec_hashes = tuple(
                    normalize_key_hash(h) for h in (getattr(auth, "secondary_key_hashes", ()) or ())
                )
                self._api_keys[entry.id] = IdentityRecord(
                    id=entry.id,
                    groups=groups,
                    roles=roles,
                    auth_type="api_key",
                    key_hash_hex=normalize_key_hash(auth.key_hash),
                    key_id=getattr(auth, "key_id", None),
                    secondary_key_hashes_hex=sec_hashes,
                    expires_at=getattr(auth, "expires_at", None),
                    revoked=bool(getattr(auth, "revoked", False)),
                )

    @property
    def has_api_keys(self) -> bool:
        """Return True if at least one API key or OAuth verifier is configured."""
        return bool(self._api_keys) or self._oauth is not None

    @property
    def has_oauth(self) -> bool:
        """Return True if OAuth 2.1 JWT verification is enabled."""
        return self._oauth is not None

    @property
    def has_stdio_identity(self) -> bool:
        """Return True if a stdio_config identity is configured."""
        return self._stdio_identity is not None

    def resolve_stdio_identity(self) -> IdentityRecord:
        """Return the configured stdio identity, or anonymous when none is configured."""
        if self._stdio_identity is not None:
            return self._stdio_identity
        return IdentityRecord(id="anonymous", groups=frozenset(), auth_type="stdio_config")

    def authenticate_bearer(
        self,
        authorization_header: str | None,
        *,
        now: datetime | None = None,
    ) -> IdentityRecord | None:
        """Authenticate an HTTP ``Authorization: Bearer mcpgw_<id>_<secret>`` header."""
        if not authorization_header:
            return None
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        parsed = parse_api_key_token(token)
        if parsed is None:
            return None
        key_id, secret = parsed
        record = self._api_keys.get(key_id)
        if record is None or record.key_hash_hex is None:
            # Perform a dummy hash so unknown ids do not skip SHA-256 work.
            hashlib.sha256(secret.encode("utf-8")).hexdigest()
            return None
        computed_hex = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        candidate_hashes = (record.key_hash_hex, *record.secondary_key_hashes_hex)
        matched = False
        for candidate in candidate_hashes:
            if hmac.compare_digest(computed_hex, candidate):
                matched = True
        if not matched or record.revoked:
            return None
        if record.expires_at is not None:
            try:
                exp_dt = datetime.fromisoformat(record.expires_at)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=UTC)
                cur_dt = now if now is not None else datetime.now(tz=UTC)
                if exp_dt <= cur_dt:
                    return None
            except ValueError:
                return None
        return record

    async def authenticate_bearer_async(
        self,
        authorization_header: str | None,
    ) -> IdentityRecord | None:
        """Authenticate either an ``mcpgw_<id>_<secret>`` API key or an OAuth 2.1 JWT."""
        sync_hit = self.authenticate_bearer(authorization_header)
        if sync_hit is not None:
            return sync_hit
        if self._oauth is None or not authorization_header:
            return None
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        return await self._oauth.authenticate_jwt(token)


def build_run_context(
    identity: IdentityRecord | str,
    *,
    groups: frozenset[str] | None = None,
    roles: frozenset[str] | None = None,
    request_id: str | None = None,
    trace_id: str | None = None,
    run_id: str | None = None,
    binding: Literal["strong", "medium", "weak", "none"] = "none",
) -> RunContext:
    """Construct a RunContext with optional run_id and binding strength."""
    if isinstance(identity, IdentityRecord):
        ident_id = identity.id
        ident_groups = identity.groups if groups is None else groups
        ident_roles = identity.roles if roles is None else roles
    else:
        ident_id = identity
        ident_groups = groups if groups is not None else frozenset()
        ident_roles = roles if roles is not None else frozenset()

    return RunContext(
        request_id=request_id or uuid.uuid4().hex,
        trace_id=trace_id or uuid.uuid4().hex,
        identity=ident_id,
        groups=ident_groups,
        roles=ident_roles,
        run_id=run_id,
        binding=binding,
    )
