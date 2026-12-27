"""External checkpoint anchoring to defeat post-checkpoint DB tail truncation."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx2

from mcpgw.evidence.canonical import canonical_json
from mcpgw.evidence.store import CheckpointRow, EvidenceStore, VerificationIssue
from mcpgw.registry.config import CheckpointAnchorConfig


@dataclass(frozen=True)
class AnchorRecord:
    """External signed checkpoint anchor record."""

    seq_from: int
    seq_to: int
    last_hash: str
    ts: str
    key_id: str
    signature_hex: str
    anchored_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "checkpoint_anchor",
            "seq_from": self.seq_from,
            "seq_to": self.seq_to,
            "last_hash": self.last_hash,
            "ts": self.ts,
            "key_id": self.key_id,
            "signature_hex": self.signature_hex,
            "anchored_at": self.anchored_at,
        }

    @classmethod
    def from_checkpoint(cls, cp: CheckpointRow) -> AnchorRecord:
        return cls(
            seq_from=cp.seq_from,
            seq_to=cp.seq_to,
            last_hash=cp.last_hash,
            ts=cp.ts,
            key_id=cp.key_id,
            signature_hex=cp.signature.hex(),
            anchored_at=datetime.now(tz=UTC).isoformat(),
        )


class CheckpointAnchor(Protocol):
    """External witness destination for signed evidence checkpoints."""

    async def publish(self, checkpoint: CheckpointRow) -> AnchorRecord: ...


class FileAppendAnchor:
    """Append-only local/mounted witness JSONL anchor with fsync durability."""

    def __init__(self, path: Path) -> None:
        self.path = path

    async def publish(self, checkpoint: CheckpointRow) -> AnchorRecord:
        rec = AnchorRecord.from_checkpoint(checkpoint)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = canonical_json(rec.to_dict()) + "\n"
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        return rec


class WebhookAnchor:
    """Signed HTTP webhook anchor posting checkpoint commitments externally."""

    def __init__(
        self,
        url: str,
        *,
        secret: str | None = None,
        timeout_s: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        ssrf_protection: bool = True,
        allow_private_networks: bool = False,
        allow_loopback: bool = False,
    ) -> None:
        self.url = url
        self.secret = secret
        self.timeout_s = timeout_s
        self._client = client
        self.ssrf_protection = ssrf_protection
        self.allow_private_networks = allow_private_networks
        self.allow_loopback = allow_loopback

    async def publish(self, checkpoint: CheckpointRow) -> AnchorRecord:
        if self._client is None and self.ssrf_protection:
            from mcpgw.edge.network import validate_upstream_url

            await asyncio.to_thread(
                validate_upstream_url,
                self.url,
                allow_private_networks=self.allow_private_networks,
                allow_loopback=self.allow_loopback,
            )
        rec = AnchorRecord.from_checkpoint(checkpoint)
        body = canonical_json(rec.to_dict()).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.secret:
            sig = hmac.new(self.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-MCPGW-Anchor-Signature"] = f"sha256={sig}"

        owns_client = self._client is None
        client = self._client or httpx2.AsyncClient(timeout=self.timeout_s)
        try:
            resp = await client.post(self.url, content=body, headers=headers)
            resp.raise_for_status()
        finally:
            if owns_client:
                await client.aclose()
        return rec


class S3ObjectLockAnchor:
    """WORM S3 Object Lock checkpoint anchor (uses boto3 when installed or injected client)."""

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "mcpgw/checkpoints",
        region: str | None = None,
        object_lock_mode: str = "GOVERNANCE",
        retain_days: int = 365,
        s3_client: Any = None,
    ) -> None:
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.region = region
        self.object_lock_mode = object_lock_mode
        self.retain_days = retain_days
        self._s3_client = s3_client

    def _get_client(self) -> Any:
        if self._s3_client is not None:
            return self._s3_client
        import boto3

        return boto3.client("s3", region_name=self.region)

    async def publish(self, checkpoint: CheckpointRow) -> AnchorRecord:
        rec = AnchorRecord.from_checkpoint(checkpoint)
        key = f"{self.prefix}/cp_{checkpoint.seq_from:012d}_{checkpoint.seq_to:012d}.json"
        retain_until = datetime.now(tz=UTC) + timedelta(days=self.retain_days)
        body = canonical_json(rec.to_dict()).encode("utf-8")

        def _put() -> None:
            client = self._get_client()
            client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=body,
                ContentType="application/json",
                ObjectLockMode=self.object_lock_mode,
                ObjectLockRetainUntilDate=retain_until,
            )

        await asyncio.to_thread(_put)
        return rec


def build_checkpoint_anchors(
    configs: Sequence[CheckpointAnchorConfig],
    *,
    config_dir: Path | None = None,
) -> list[CheckpointAnchor]:
    """Instantiate configured external checkpoint anchors."""
    anchors: list[CheckpointAnchor] = []
    for cfg in configs:
        if cfg.type == "file" and cfg.path:
            p = Path(cfg.path)
            if not p.is_absolute() and config_dir is not None:
                p = config_dir / p
            anchors.append(FileAppendAnchor(p))
        elif cfg.type == "webhook" and cfg.url:
            sec = os.environ.get(cfg.secret_env) if cfg.secret_env else None
            anchors.append(
                WebhookAnchor(
                    cfg.url,
                    secret=sec,
                    ssrf_protection=cfg.ssrf_protection,
                    allow_private_networks=cfg.allow_private_networks,
                    allow_loopback=cfg.allow_loopback,
                )
            )
        elif cfg.type == "s3_object_lock" and cfg.bucket:
            anchors.append(
                S3ObjectLockAnchor(
                    bucket=cfg.bucket,
                    prefix=cfg.prefix,
                    region=cfg.region,
                    object_lock_mode=cfg.object_lock_mode,
                    retain_days=cfg.retain_days,
                )
            )
    return anchors


def load_anchor_records_from_file(path: Path) -> list[AnchorRecord]:
    """Read externally anchored checkpoint JSONL records from ``path``."""
    records: list[AnchorRecord] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        data = json.loads(line)
        records.append(
            AnchorRecord(
                seq_from=int(data["seq_from"]),
                seq_to=int(data["seq_to"]),
                last_hash=str(data["last_hash"]),
                ts=str(data["ts"]),
                key_id=str(data["key_id"]),
                signature_hex=str(data["signature_hex"]),
                anchored_at=str(data.get("anchored_at", "")),
            )
        )
    return records


def verify_against_anchors(
    store: EvidenceStore,
    anchors: Sequence[AnchorRecord],
) -> list[VerificationIssue]:
    """Detect tail truncation or checkpoint divergence against external anchor commitments."""
    if not anchors:
        return []
    checkpoints = store.list_checkpoints()
    by_range = {(cp.seq_from, cp.seq_to): cp for cp in checkpoints}
    max_db_seq = max((cp.seq_to for cp in checkpoints), default=0)

    issues: list[VerificationIssue] = []
    for anc in anchors:
        matched = by_range.get((anc.seq_from, anc.seq_to))
        if matched is None:
            issues.append(
                VerificationIssue(
                    seq=anc.seq_to,
                    kind="checkpoint_missing",
                    detail=(
                        f"Tail truncation detected: external anchor requires checkpoint "
                        f"{anc.seq_from}..{anc.seq_to} (db max checkpoint seq_to={max_db_seq})"
                    ),
                )
            )
            continue
        if matched.last_hash != anc.last_hash or matched.signature.hex() != anc.signature_hex:
            issues.append(
                VerificationIssue(
                    seq=anc.seq_to,
                    kind="checkpoint_hash_mismatch",
                    detail=(
                        f"External anchor mismatch at {anc.seq_from}..{anc.seq_to}: "
                        f"expected hash {anc.last_hash[:12]}..., got {matched.last_hash[:12]}..."
                    ),
                )
            )
    return issues
