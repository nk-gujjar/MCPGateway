"""Gateway-issued run tokens providing strong run binding."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from typing import Protocol

from mcpgw.identity.models import RunTokenClaims

_RUN_TOKEN_PREFIX = "mcpgw_rt_"


class JtiRevocationStore(Protocol):
    """Protocol for checking and recording revoked run-token ``jti`` values."""

    def is_revoked(self, jti: str, *, now: float | None = None) -> bool: ...
    def revoke(self, jti: str, *, exp: int) -> None: ...


class MemoryJtiRevocationStore:
    """Thread-safe bounded in-memory ``jti`` revocation list with expiry pruning."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked: dict[str, int] = {}

    def _prune(self, now_s: int) -> None:
        expired = [k for k, exp in self._revoked.items() if exp <= now_s]
        for k in expired:
            del self._revoked[k]

    def revoke(self, jti: str, *, exp: int) -> None:
        now_s = int(time.time())
        with self._lock:
            self._prune(now_s)
            self._revoked[jti] = exp

    def is_revoked(self, jti: str, *, now: float | None = None) -> bool:
        now_s = int(time.time() if now is None else now)
        with self._lock:
            self._prune(now_s)
            exp = self._revoked.get(jti)
            return exp is not None and exp > now_s


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def resolve_run_token_secret(raw_secret: str | None = None) -> bytes:
    """Derive a 32-byte HMAC key from an env secret or generate an ephemeral process secret."""
    if raw_secret and raw_secret.strip():
        return hashlib.sha256(raw_secret.strip().encode("utf-8")).digest()
    return secrets.token_bytes(32)


def issue_run_token(
    secret: bytes,
    *,
    identity: str,
    run_id: str | None = None,
    ttl_s: float = 900.0,
    now: float | None = None,
) -> tuple[str, RunTokenClaims]:
    """Issue an HMAC-SHA256 signed run token bound strictly to ``identity`` and ``run_id``."""
    clean_identity = identity.strip()
    if not clean_identity:
        raise ValueError("identity must not be empty")
    now_s = int(time.time() if now is None else now)
    exp_s = now_s + max(1, int(ttl_s))
    resolved_run = run_id.strip() if run_id and run_id.strip() else f"run_{uuid.uuid4().hex[:20]}"
    jti = secrets.token_hex(12)
    payload_dict = {
        "run_id": resolved_run,
        "identity": clean_identity,
        "exp": exp_s,
        "jti": jti,
    }
    payload_b64 = _b64u_encode(
        json.dumps(payload_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    sig_bytes = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    token = f"{_RUN_TOKEN_PREFIX}{payload_b64}.{_b64u_encode(sig_bytes)}"
    return token, RunTokenClaims(run_id=resolved_run, identity=clean_identity, exp=exp_s, jti=jti)


def verify_run_token(
    token: str | None,
    secret: bytes,
    *,
    expected_identity: str,
    now: float | None = None,
    revocation_store: JtiRevocationStore | None = None,
) -> RunTokenClaims | None:
    """Verify signature, expiry, revocation (``jti``), and identity binding."""
    if not token or not token.startswith(_RUN_TOKEN_PREFIX):
        return None
    body = token[len(_RUN_TOKEN_PREFIX) :]
    if "." not in body:
        return None
    payload_b64, sig_b64 = body.split(".", 1)
    if not payload_b64 or not sig_b64:
        return None

    expected_sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64u_decode(sig_b64)
    except Exception:
        return None
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None

    try:
        parsed = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None

    run_id = parsed.get("run_id")
    ident = parsed.get("identity")
    exp = parsed.get("exp")
    jti = parsed.get("jti")
    if (
        not isinstance(run_id, str)
        or not run_id.strip()
        or not isinstance(ident, str)
        or not isinstance(exp, int)
        or isinstance(exp, bool)
        or not isinstance(jti, str)
    ):
        return None

    if not hmac.compare_digest(ident, expected_identity):
        return None

    now_s = time.time() if now is None else now
    if exp <= int(now_s):
        return None
    if revocation_store is not None and revocation_store.is_revoked(jti, now=now_s):
        return None

    return RunTokenClaims(run_id=run_id.strip(), identity=ident, exp=exp, jti=jti)
