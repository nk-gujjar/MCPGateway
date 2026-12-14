"""AES-GCM envelope encryption and pluggable KEK/KMS wrapping for CredentialStore."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Mapping
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_LEN = 12


def derive_aes256_key(raw_key: str | bytes) -> bytes:
    """Normalize a base64/hex/passphrase KEK input into a deterministic 32-byte AES key."""
    if isinstance(raw_key, bytes):
        if len(raw_key) == 32:
            return raw_key
        return hashlib.sha256(raw_key).digest()
    stripped = raw_key.strip()
    if len(stripped) == 64:
        try:
            raw_hex = bytes.fromhex(stripped)
            if len(raw_hex) == 32:
                return raw_hex
        except ValueError:
            pass
    try:
        decoded = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(stripped.encode("utf-8")).digest()


class KmsProvider(Protocol):
    """Key-encryption-key (KEK) wrapping interface for envelope encryption."""

    def wrap_dek(self, dek: bytes, key_id: str) -> bytes: ...
    def unwrap_dek(self, wrapped_dek: bytes, key_id: str) -> bytes: ...


class EnvAesGcmKms:
    """Local AES-GCM KEK keyring initialized from environment or KMS key map."""

    def __init__(self, keys: Mapping[str, str | bytes]) -> None:
        if not keys:
            raise ValueError("EnvAesGcmKms requires at least one KEK entry")
        self._keys: dict[str, bytes] = {k: derive_aes256_key(v) for k, v in keys.items()}

    def add_key(self, key_id: str, raw_key: str | bytes) -> None:
        """Register an additional KEK version for rotation without restart."""
        self._keys[key_id] = derive_aes256_key(raw_key)

    def wrap_dek(self, dek: bytes, key_id: str) -> bytes:
        """Encrypt a 32-byte data encryption key under KEK ``key_id``."""
        kek = self._keys.get(key_id)
        if kek is None:
            raise KeyError(f"Unknown KEK key_id: {key_id}")
        nonce = secrets.token_bytes(_NONCE_LEN)
        ct = AESGCM(kek).encrypt(nonce, dek, key_id.encode("utf-8"))
        return nonce + ct

    def unwrap_dek(self, wrapped_dek: bytes, key_id: str) -> bytes:
        """Decrypt a wrapped data encryption key using KEK ``key_id``."""
        kek = self._keys.get(key_id)
        if kek is None:
            raise KeyError(f"Unknown KEK key_id: {key_id}")
        if len(wrapped_dek) <= _NONCE_LEN:
            raise ValueError("Malformed wrapped DEK")
        nonce, ct = wrapped_dek[:_NONCE_LEN], wrapped_dek[_NONCE_LEN:]
        return AESGCM(kek).decrypt(nonce, ct, key_id.encode("utf-8"))


def envelope_encrypt(
    plaintext: bytes,
    kms: KmsProvider,
    key_id: str,
) -> tuple[bytes, bytes]:
    """Encrypt ``plaintext`` with a fresh random DEK wrapped by ``kms``."""
    dek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(_NONCE_LEN)
    ciphertext = nonce + AESGCM(dek).encrypt(nonce, plaintext, None)
    wrapped_dek = kms.wrap_dek(dek, key_id)
    return ciphertext, wrapped_dek


def envelope_decrypt(
    ciphertext: bytes,
    wrapped_dek: bytes,
    kms: KmsProvider,
    key_id: str,
) -> bytes:
    """Unwrap DEK via ``kms`` and decrypt ``ciphertext``."""
    if len(ciphertext) <= _NONCE_LEN:
        raise ValueError("Malformed encrypted credential payload")
    dek = kms.unwrap_dek(wrapped_dek, key_id)
    nonce, ct = ciphertext[:_NONCE_LEN], ciphertext[_NONCE_LEN:]
    return AESGCM(dek).decrypt(nonce, ct, None)
