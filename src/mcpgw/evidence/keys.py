"""Ed25519 keypair generation, passphrase handling, signing, and keyring loading."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcpgw.evidence.canonical import canonical_json

_PEM_PUBLIC_BLOCK_RE = re.compile(
    r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----",
    re.DOTALL,
)


def compute_key_id(public_key: Ed25519PublicKey) -> str:
    """Derive a deterministic 16-hex key ID from raw 32-byte Ed25519 public key bytes."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def canonical_checkpoint_payload(
    *,
    seq_from: int,
    seq_to: int,
    last_hash: str,
    ts: str,
    key_id: str,
) -> bytes:
    """Serialize canonical checkpoint metadata signed by Ed25519."""
    return canonical_json(
        {
            "seq_from": seq_from,
            "seq_to": seq_to,
            "last_hash": last_hash,
            "ts": ts,
            "key_id": key_id,
        }
    ).encode("utf-8")


@dataclass(frozen=True)
class SigningKey:
    """Loaded Ed25519 signing key paired with its key_id."""

    key_id: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    def sign_checkpoint(
        self,
        *,
        seq_from: int,
        seq_to: int,
        last_hash: str,
        ts: str,
    ) -> bytes:
        """Sign canonical checkpoint bytes using Ed25519."""
        payload = canonical_checkpoint_payload(
            seq_from=seq_from,
            seq_to=seq_to,
            last_hash=last_hash,
            ts=ts,
            key_id=self.key_id,
        )
        return self.private_key.sign(payload)


def verify_checkpoint_signature(
    public_key: Ed25519PublicKey,
    *,
    seq_from: int,
    seq_to: int,
    last_hash: str,
    ts: str,
    key_id: str,
    signature: bytes,
) -> bool:
    """Verify an Ed25519 checkpoint signature against ``public_key``."""
    payload = canonical_checkpoint_payload(
        seq_from=seq_from,
        seq_to=seq_to,
        last_hash=last_hash,
        ts=ts,
        key_id=key_id,
    )
    try:
        public_key.verify(signature, payload)
        return True
    except InvalidSignature:
        return False


def generate_ed25519_keypair(
    private_path: Path,
    public_path: Path | None = None,
    *,
    passphrase: str | None = None,
    key_id: str | None = None,
    force: bool = False,
) -> tuple[str, Path, Path]:
    """Generate and save an Ed25519 keypair with restricted private-key permissions (0600)."""
    resolved_pub = public_path if public_path is not None else private_path.with_suffix(".pub.pem")
    if not force:
        if private_path.exists():
            raise FileExistsError(f"Private key file already exists: {private_path}")
        if resolved_pub.exists():
            raise FileExistsError(f"Public key file already exists: {resolved_pub}")

    private_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_pub.parent.mkdir(parents=True, exist_ok=True)

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    derived_id = key_id.strip() if key_id and key_id.strip() else compute_key_id(pub)

    encryption: serialization.KeySerializationEncryption
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(priv_pem)
    os.chmod(private_path, 0o600)
    resolved_pub.write_bytes(pub_pem)
    os.chmod(resolved_pub, 0o644)
    return derived_id, private_path, resolved_pub


def load_private_key(
    private_path: Path,
    *,
    passphrase: str | None = None,
    key_id: str | None = None,
) -> SigningKey:
    """Load an Ed25519 private key PEM from disk."""
    raw = private_path.read_bytes()
    pwd_bytes = passphrase.encode("utf-8") if passphrase else None
    loaded = serialization.load_pem_private_key(raw, password=pwd_bytes)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key in {private_path}")
    pub = loaded.public_key()
    resolved_id = key_id.strip() if key_id and key_id.strip() else compute_key_id(pub)
    return SigningKey(key_id=resolved_id, private_key=loaded, public_key=pub)


def load_public_keyring(paths: Sequence[Path]) -> dict[str, Ed25519PublicKey]:
    """Load one or more Ed25519 public key PEM files (multi-PEM bundles supported)."""
    keyring: dict[str, Ed25519PublicKey] = {}
    for path in paths:
        if path.is_dir():
            candidates = sorted(p for p in path.glob("*.pem") if p.is_file())
        else:
            candidates = [path]
        for file_path in candidates:
            text = file_path.read_text(encoding="utf-8")
            blocks = _PEM_PUBLIC_BLOCK_RE.findall(text)
            if not blocks:
                raise ValueError(f"No PEM public keys found in {file_path}")
            for block in blocks:
                loaded = serialization.load_pem_public_key(block.encode("utf-8"))
                if not isinstance(loaded, Ed25519PublicKey):
                    raise ValueError(f"Non-Ed25519 public key in {file_path}")
                keyring[compute_key_id(loaded)] = loaded
    return keyring
