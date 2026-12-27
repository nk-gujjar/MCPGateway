"""Unified storage factory choosing SQLite WAL, SQLAlchemy Postgres, and optional Redis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import redis as redis_pkg

from mcpgw.approvals.store import ApprovalStore
from mcpgw.creds.store import CredentialStore, resolve_default_kms
from mcpgw.evidence.store import EvidenceStore
from mcpgw.pins.store import PinStore
from mcpgw.provenance.store import RunStore
from mcpgw.registry.config import CredentialsConfig, GatewayConfig, RedisConfig, RunsConfig
from mcpgw.storage.redis_stores import (
    InMemoryRedis,
    RedisCounterStore,
    RedisJtiRevocationStore,
    RedisLike,
    RedisRunStore,
)
from mcpgw.storage.sqlalchemy_stores import (
    SqlAlchemyApprovalStore,
    SqlAlchemyEvidenceStore,
    SqlAlchemyPinStore,
    SqlAlchemyRunStore,
    create_gateway_engine,
)


def is_postgres_url(url: str) -> bool:
    """Return True when ``url`` points to a PostgreSQL database."""
    lower = url.strip().lower()
    return lower.startswith("postgresql") or lower.startswith("postgres://")


def create_redis_client(cfg: RedisConfig) -> RedisLike:
    """Connect a synchronous Redis client from ``RedisConfig``."""
    client: Any = redis_pkg.Redis.from_url(cfg.url, decode_responses=False)
    return client  # type: ignore[no-any-return]


@dataclass
class GatewayStores:
    """Resolved store bundle for a GatewayServer instance."""

    evidence: EvidenceStore | SqlAlchemyEvidenceStore
    pins: PinStore | SqlAlchemyPinStore
    runs: RunStore | SqlAlchemyRunStore | RedisRunStore
    approvals: ApprovalStore | SqlAlchemyApprovalStore
    credentials: CredentialStore
    counters: RedisCounterStore | None = None
    jti_revocations: RedisJtiRevocationStore | None = None

    def close(self) -> None:
        self.evidence.close()
        self.pins.close()
        self.runs.close()
        self.approvals.close()
        self.credentials.close()


def open_gateway_stores(
    config: GatewayConfig,
    *,
    resolved_storage_url: str,
    redis_client: RedisLike | None = None,
) -> GatewayStores:
    """Open SQLite WAL or SQLAlchemy Postgres stores + optional Redis runs/counters."""
    runs_cfg = config.runs or RunsConfig()
    apr_ttl = config.approvals.ttl_s if config.approvals else 300.0
    creds_cfg = config.credentials or CredentialsConfig()
    kms = resolve_default_kms(
        kek_env=creds_cfg.kek_env,
        default_key_id=creds_cfg.default_key_id,
    )
    credentials = CredentialStore(
        resolved_storage_url,
        kms=kms,
        default_key_id=creds_cfg.default_key_id,
    )

    if is_postgres_url(resolved_storage_url):
        engine = create_gateway_engine(resolved_storage_url)
        evidence: Any = SqlAlchemyEvidenceStore(resolved_storage_url, engine=engine)
        pins: Any = SqlAlchemyPinStore(resolved_storage_url, engine=engine)
        approvals: Any = SqlAlchemyApprovalStore(
            resolved_storage_url, default_ttl_s=apr_ttl, engine=engine
        )
        sql_runs: Any = SqlAlchemyRunStore(
            resolved_storage_url,
            idle_window_s=runs_cfg.idle_window_s,
            ttl_s=runs_cfg.ttl_s,
            max_fingerprints_per_run=runs_cfg.max_fingerprints,
            engine=engine,
        )
    else:
        evidence = EvidenceStore(resolved_storage_url)
        pins = PinStore(resolved_storage_url)
        approvals = ApprovalStore(resolved_storage_url, default_ttl_s=apr_ttl)
        sql_runs = RunStore(
            resolved_storage_url,
            idle_window_s=runs_cfg.idle_window_s,
            ttl_s=runs_cfg.ttl_s,
            max_fingerprints_per_run=runs_cfg.max_fingerprints,
        )

    counters: RedisCounterStore | None = None
    jti_revocations: RedisJtiRevocationStore | None = None
    runs_store: Any = sql_runs
    if redis_client is not None or config.storage.redis is not None:
        r_cfg = config.storage.redis or RedisConfig()
        r_cli = redis_client if redis_client is not None else create_redis_client(r_cfg)
        runs_store = RedisRunStore(
            r_cli,
            key_prefix=r_cfg.key_prefix,
            idle_window_s=runs_cfg.idle_window_s,
            ttl_s=runs_cfg.ttl_s,
            max_fingerprints_per_run=runs_cfg.max_fingerprints,
        )
        if redis_client is None:
            runs_store._owns_client = True
        counters = RedisCounterStore(r_cli, key_prefix=r_cfg.key_prefix)
        jti_revocations = RedisJtiRevocationStore(r_cli, key_prefix=r_cfg.key_prefix)

    return GatewayStores(
        evidence=evidence,
        pins=pins,
        runs=runs_store,
        approvals=approvals,
        credentials=credentials,
        counters=counters,
        jti_revocations=jti_revocations,
    )


__all__ = [
    "GatewayStores",
    "InMemoryRedis",
    "RedisCounterStore",
    "RedisJtiRevocationStore",
    "RedisLike",
    "RedisRunStore",
    "SqlAlchemyApprovalStore",
    "SqlAlchemyEvidenceStore",
    "SqlAlchemyPinStore",
    "SqlAlchemyRunStore",
    "create_gateway_engine",
    "create_redis_client",
    "is_postgres_url",
    "open_gateway_stores",
]
