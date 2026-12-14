"""Envelope-encrypted credential broker package."""

from mcpgw.creds.crypto import (
    EnvAesGcmKms,
    KmsProvider,
    derive_aes256_key,
    envelope_decrypt,
    envelope_encrypt,
)
from mcpgw.creds.store import (
    CredentialMetadata,
    CredentialStore,
    CredentialType,
    build_sqlalchemy_url,
    resolve_default_kms,
)

__all__ = [
    "CredentialMetadata",
    "CredentialStore",
    "CredentialType",
    "EnvAesGcmKms",
    "KmsProvider",
    "build_sqlalchemy_url",
    "derive_aes256_key",
    "envelope_decrypt",
    "envelope_encrypt",
    "resolve_default_kms",
]
