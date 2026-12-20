"""Envelope-encrypted upstream credential broker backed by SQLite or Postgres (SQLAlchemy)."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import (
    Column,
    Engine,
    LargeBinary,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    select,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from mcpgw.creds.crypto import EnvAesGcmKms, KmsProvider, envelope_decrypt, envelope_encrypt

CredentialType = Literal["none", "static_header", "oauth_per_user", "token_exchange"]

_META = MetaData()
_CREDENTIALS_TABLE = Table(
    "credentials",
    _META,
    Column("id", String, primary_key=True),
    Column("type", String, nullable=False),
    Column("ciphertext", LargeBinary, nullable=False),
    Column("wrapped_dek", LargeBinary, nullable=False),
    Column("key_id", String, nullable=False),
    Column("rotated_at", String, nullable=False),
)


@dataclass(frozen=True)
class CredentialMetadata:
    """Non-secret metadata view of a stored credential."""

    id: str
    type: CredentialType
    key_id: str
    rotated_at: str


def build_sqlalchemy_url(raw_url: str | Path) -> str:
    """Normalize Path or SQLite/Postgres URL into a SQLAlchemy connection string."""
    if isinstance(raw_url, Path):
        return f"sqlite:///{raw_url}"
    text = str(raw_url)
    if text.startswith("postgresql://"):
        return "postgresql+psycopg://" + text[len("postgresql://") :]
    if text.startswith("postgres://"):
        return "postgresql+psycopg://" + text[len("postgres://") :]
    if "://" not in text:
        return f"sqlite:///{text}"
    return text


def resolve_default_kms(
    *,
    kek_env: str = "MCPGW_KEK",
    default_key_id: str = "kek-v1",
) -> EnvAesGcmKms:
    """Load master KEK from environment (generating an ephemeral dev KEK if absent)."""
    raw = os.environ.get(kek_env, "").strip()
    if not raw:
        raw = "mcpgw-ephemeral-dev-kek-change-in-prod"
    return EnvAesGcmKms({default_key_id: raw})


class CredentialStore:
    """Encrypted credential broker resolving per-server outbound headers with hot rotation."""

    def __init__(
        self,
        db_url: str | Path,
        *,
        kms: KmsProvider | None = None,
        default_key_id: str = "kek-v1",
    ) -> None:
        self.db_url = build_sqlalchemy_url(db_url)
        self.default_key_id = default_key_id
        self.kms: KmsProvider = kms or resolve_default_kms(default_key_id=default_key_id)
        self._engine: Engine = create_engine(self.db_url, future=True)
        _META.create_all(self._engine)
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, dict[str, str]]] = {}

    def close(self) -> None:
        """Dispose underlying SQLAlchemy engine connections."""
        self._engine.dispose()

    def _upsert(
        self,
        *,
        cred_id: str,
        cred_type: str,
        ciphertext: bytes,
        wrapped_dek: bytes,
        key_id: str,
        rotated_at: str,
    ) -> None:
        values = {
            "id": cred_id,
            "type": cred_type,
            "ciphertext": ciphertext,
            "wrapped_dek": wrapped_dek,
            "key_id": key_id,
            "rotated_at": rotated_at,
        }
        with self._engine.begin() as conn:
            if self._engine.dialect.name == "sqlite":
                stmt = sqlite_insert(_CREDENTIALS_TABLE).values(**values)
                stmt = stmt.on_conflict_do_update(
                    index_elements=["id"],
                    set_={k: v for k, v in values.items() if k != "id"},
                )
                conn.execute(stmt)
            elif self._engine.dialect.name == "postgresql":
                pg_stmt = pg_insert(_CREDENTIALS_TABLE).values(**values)
                pg_stmt = pg_stmt.on_conflict_do_update(
                    index_elements=["id"],
                    set_={k: v for k, v in values.items() if k != "id"},
                )
                conn.execute(pg_stmt)
            else:
                conn.execute(delete(_CREDENTIALS_TABLE).where(_CREDENTIALS_TABLE.c.id == cred_id))
                conn.execute(_CREDENTIALS_TABLE.insert().values(**values))

    def put_secret(
        self,
        cred_id: str,
        cred_type: CredentialType,
        payload: Mapping[str, Any],
        *,
        key_id: str | None = None,
    ) -> CredentialMetadata:
        """Encrypt and persist a secret credential under ``cred_id``."""
        active_key_id = key_id or self.default_key_id
        serialized = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        ciphertext, wrapped_dek = envelope_encrypt(serialized, self.kms, active_key_id)
        now_iso = datetime.now(tz=UTC).isoformat()
        with self._lock:
            self._upsert(
                cred_id=cred_id,
                cred_type=cred_type,
                ciphertext=ciphertext,
                wrapped_dek=wrapped_dek,
                key_id=active_key_id,
                rotated_at=now_iso,
            )
            self._cache.pop(cred_id, None)
        return CredentialMetadata(
            id=cred_id,
            type=cred_type,
            key_id=active_key_id,
            rotated_at=now_iso,
        )

    def put_static_header(
        self,
        cred_id: str,
        *,
        header_name: str = "Authorization",
        header_value: str,
        key_id: str | None = None,
    ) -> CredentialMetadata:
        """Store an encrypted ``static_header`` upstream credential."""
        return self.put_static_headers(
            cred_id,
            {header_name: header_value},
            key_id=key_id,
        )

    def put_static_headers(
        self,
        cred_id: str,
        headers: Mapping[str, str],
        *,
        key_id: str | None = None,
    ) -> CredentialMetadata:
        """Store one or more encrypted outbound HTTP headers under ``cred_id``."""
        if not headers:
            raise ValueError("At least one HTTP header is required")
        cleaned: dict[str, str] = {}
        for k, v in headers.items():
            name = str(k).strip()
            val = str(v)
            if not name or any(ch in name for ch in "\r\n:"):
                raise ValueError(f"Invalid HTTP header name: {k!r}")
            if not val or any(ch in val for ch in "\r\n"):
                raise ValueError(f"Invalid value for HTTP header '{name}'")
            cleaned[name] = val
        if len(cleaned) == 1:
            hdr_name, hdr_val = next(iter(cleaned.items()))
            payload: dict[str, object] = {"header": hdr_name, "value": hdr_val}
        else:
            payload = {"headers": cleaned}
        return self.put_secret(
            cred_id,
            "static_header",
            payload,
            key_id=key_id,
        )

    def has_credential(self, cred_ref: str | None) -> bool:
        """Return True when ``cred_ref`` exists in the store (without decrypting secrets)."""
        if not cred_ref:
            return False
        with self._engine.connect() as conn:
            row = conn.execute(
                select(_CREDENTIALS_TABLE.c.id).where(_CREDENTIALS_TABLE.c.id == cred_ref)
            ).fetchone()
        return row is not None

    def resolve_headers(self, cred_ref: str | None, *, strict: bool = False) -> dict[str, str]:
        """Decrypt and return outbound HTTP headers for ``cred_ref`` without restart."""
        if not cred_ref:
            return {}
        with self._engine.connect() as conn:
            row = conn.execute(
                select(_CREDENTIALS_TABLE).where(_CREDENTIALS_TABLE.c.id == cred_ref)
            ).fetchone()
        if row is None:
            if strict:
                raise KeyError(f"Credential '{cred_ref}' not found in credential store")
            return {}

        c_type = str(row.type)
        if c_type == "none":
            return {}
        rotated_at = str(row.rotated_at)
        with self._lock:
            cached = self._cache.get(cred_ref)
            if cached is not None and cached[0] == rotated_at:
                return dict(cached[1])

        plaintext = envelope_decrypt(
            bytes(row.ciphertext),
            bytes(row.wrapped_dek),
            self.kms,
            str(row.key_id),
        )
        data = json.loads(plaintext.decode("utf-8"))
        headers: dict[str, str] = {}
        if c_type == "static_header":
            if isinstance(data.get("headers"), Mapping):
                for k, v in data["headers"].items():
                    if str(v):
                        headers[str(k)] = str(v)
            else:
                hdr = str(data.get("header") or "Authorization")
                val = str(data.get("value") or "")
                if val:
                    headers[hdr] = val
        elif isinstance(data.get("headers"), Mapping):
            for k, v in data["headers"].items():
                headers[str(k)] = str(v)

        if strict and not headers:
            raise KeyError(f"Credential '{cred_ref}' contains no usable headers")

        with self._lock:
            self._cache[cred_ref] = (rotated_at, headers)
        return dict(headers)

    def rotate_secret(
        self,
        cred_id: str,
        payload: Mapping[str, str],
        *,
        key_id: str | None = None,
    ) -> CredentialMetadata:
        """Rotate credential material immediately without gateway restart."""
        with self._engine.connect() as conn:
            row = conn.execute(
                select(_CREDENTIALS_TABLE.c.type).where(_CREDENTIALS_TABLE.c.id == cred_id)
            ).fetchone()
        if row is None:
            raise KeyError(f"Credential not found: {cred_id}")
        return self.put_secret(cred_id, row.type, payload, key_id=key_id)

    def rotate_kek(self, new_key_id: str, new_raw_key: str | bytes | None = None) -> int:
        """Re-wrap every stored DEK under ``new_key_id`` without plaintext exposure or restart."""
        if new_raw_key is not None and isinstance(self.kms, EnvAesGcmKms):
            self.kms.add_key(new_key_id, new_raw_key)
        count = 0
        now_iso = datetime.now(tz=UTC).isoformat()
        with self._lock:
            with self._engine.connect() as conn:
                rows = conn.execute(select(_CREDENTIALS_TABLE)).fetchall()
            for row in rows:
                dek = self.kms.unwrap_dek(bytes(row.wrapped_dek), str(row.key_id))
                new_wrapped = self.kms.wrap_dek(dek, new_key_id)
                self._upsert(
                    cred_id=str(row.id),
                    cred_type=str(row.type),
                    ciphertext=bytes(row.ciphertext),
                    wrapped_dek=new_wrapped,
                    key_id=new_key_id,
                    rotated_at=now_iso,
                )
                self._cache.pop(str(row.id), None)
                count += 1
            self.default_key_id = new_key_id
        return count

    def list_metadata(self) -> list[CredentialMetadata]:
        """Return safe non-secret metadata for every stored credential."""
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(
                    _CREDENTIALS_TABLE.c.id,
                    _CREDENTIALS_TABLE.c.type,
                    _CREDENTIALS_TABLE.c.key_id,
                    _CREDENTIALS_TABLE.c.rotated_at,
                ).order_by(_CREDENTIALS_TABLE.c.id.asc())
            ).fetchall()
        return [
            CredentialMetadata(
                id=str(r.id),
                type=r.type,
                key_id=str(r.key_id),
                rotated_at=str(r.rotated_at),
            )
            for r in rows
        ]

    def delete(self, cred_id: str) -> bool:
        """Remove a credential by ID."""
        with self._lock:
            self._cache.pop(cred_id, None)
            with self._engine.begin() as conn:
                res = conn.execute(
                    delete(_CREDENTIALS_TABLE).where(_CREDENTIALS_TABLE.c.id == cred_id)
                )
                return bool(res.rowcount and res.rowcount > 0)
