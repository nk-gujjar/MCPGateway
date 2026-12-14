"""OAuth 2.1 resource-server JWT validation with strict algorithm allowlist & JWKS cache."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable, Mapping
from typing import Any

import httpx
import jwt
from jwt.exceptions import InvalidTokenError

from mcpgw.identity.models import IdentityRecord


class OAuthVerifier:
    """Validates Bearer JWTs against static or remote JWKS using strict claim & alg checks."""

    def __init__(
        self,
        *,
        audience: str,
        issuer: str | None = None,
        jwks: Mapping[str, Any] | None = None,
        jwks_url: str | None = None,
        allowed_algorithms: Iterable[str] = ("RS256", "ES256", "EdDSA"),
        groups_claim: str = "groups",
        default_groups: Iterable[str] = (),
        jwks_cache_ttl_s: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.audience = audience.strip()
        if not self.audience:
            raise ValueError("OAuth audience must not be empty")
        self.issuer = issuer.strip() if issuer and issuer.strip() else None
        self.jwks_url = jwks_url.strip() if jwks_url and jwks_url.strip() else None
        algs = tuple(a.strip() for a in allowed_algorithms if a and a.strip())
        if not algs or any(a.lower() == "none" for a in algs):
            raise ValueError("allowed_algorithms must exclude 'none' and contain >= 1 algorithm")
        self.allowed_algorithms = algs
        self.groups_claim = groups_claim
        self.default_groups = frozenset(str(g) for g in default_groups if str(g).strip())
        self.jwks_cache_ttl_s = max(1.0, jwks_cache_ttl_s)
        self._static_keys: list[Mapping[str, Any]] = (
            list(jwks.get("keys", ())) if jwks is not None else []
        )
        self._cached_keys: list[Mapping[str, Any]] = []
        self._cache_expires_at: float = 0.0
        self._client = client
        self._lock = asyncio.Lock()

    async def _get_keys(self, *, force_refresh: bool = False) -> list[Mapping[str, Any]]:
        if self._static_keys and self.jwks_url is None:
            return self._static_keys
        now = time.monotonic()
        if not force_refresh and self._cached_keys and now < self._cache_expires_at:
            return self._cached_keys
        if not self.jwks_url:
            return self._static_keys

        async with self._lock:
            now = time.monotonic()
            if not force_refresh and self._cached_keys and now < self._cache_expires_at:
                return self._cached_keys
            if self._client is not None:
                resp = await self._client.get(self.jwks_url, timeout=5.0)
                resp.raise_for_status()
                data = resp.json()
            else:
                async with httpx.AsyncClient(timeout=5.0, trust_env=False) as tmp_client:
                    resp = await tmp_client.get(self.jwks_url)
                    resp.raise_for_status()
                    data = resp.json()
            keys = data.get("keys")
            if isinstance(keys, list):
                self._cached_keys = [k for k in keys if isinstance(k, Mapping)]
                self._cache_expires_at = time.monotonic() + self.jwks_cache_ttl_s
        return self._cached_keys or self._static_keys

    def _select_jwk(
        self,
        keys: list[Mapping[str, Any]],
        kid: str | None,
    ) -> list[Mapping[str, Any]]:
        if kid:
            exact = [k for k in keys if k.get("kid") == kid]
            if exact:
                return exact
        return keys

    def verify_jwt_with_keys(
        self,
        token: str,
        keys: list[Mapping[str, Any]],
        *,
        leeway_s: float = 0.0,
    ) -> IdentityRecord | None:
        """Synchronously verify ``token`` against supplied JWK dictionaries."""
        if not token or token.count(".") != 2 or not keys:
            return None
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError:
            return None

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none" or alg not in self.allowed_algorithms:
            return None

        kid = header.get("kid")
        candidates = self._select_jwk(keys, kid if isinstance(kid, str) else None)
        if not candidates:
            return None

        required = ["sub", "exp", "aud"]
        if self.issuer is not None:
            required.append("iss")

        for jwk_dict in candidates:
            try:
                signing_key = jwt.PyJWK.from_dict(dict(jwk_dict)).key
                decoded = jwt.decode(
                    token,
                    signing_key,
                    algorithms=[alg],
                    audience=self.audience,
                    issuer=self.issuer,
                    leeway=leeway_s,
                    options={
                        "verify_signature": True,
                        "verify_exp": True,
                        "verify_nbf": True,
                        "verify_aud": True,
                        "verify_iss": self.issuer is not None,
                        "require": required,
                    },
                )
            except Exception:
                continue

            sub = decoded.get("sub")
            if not isinstance(sub, str) or not sub.strip():
                return None

            groups: set[str] = set(self.default_groups)
            raw_groups = decoded.get(self.groups_claim)
            if isinstance(raw_groups, list):
                groups.update(str(g).strip() for g in raw_groups if str(g).strip())
            elif isinstance(raw_groups, str) and raw_groups.strip():
                groups.update(raw_groups.split())
            else:
                scope_val = decoded.get("scope")
                if isinstance(scope_val, str) and scope_val.strip():
                    groups.update(scope_val.split())

            return IdentityRecord(
                id=sub.strip(),
                groups=frozenset(groups),
                auth_type="oauth_jwt",
            )
        return None

    async def authenticate_jwt(self, token: str) -> IdentityRecord | None:
        """Verify an OAuth 2.1 JWT access token asynchronously (with JWKS cache refresh)."""
        try:
            keys = await self._get_keys(force_refresh=False)
        except Exception:
            return None
        ident = self.verify_jwt_with_keys(token, keys)
        if ident is None and self.jwks_url:
            try:
                refreshed = await self._get_keys(force_refresh=True)
                ident = self.verify_jwt_with_keys(token, refreshed)
            except Exception:
                return None
        return ident
