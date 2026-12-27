"""Gateway MCP server with identity, policy, pins, provenance, approvals, and resilience."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import sqlite3
import time
import uuid
import weakref
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, cast

import uvicorn
from mcp import types
from mcp.server import NotificationOptions, Server
from mcp.server.context import ServerRequestContext
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.shared.exceptions import MCPError
from starlette.types import ASGIApp, Receive, Scope, Send

from mcpgw import __version__
from mcpgw.admin.api import build_admin_routes
from mcpgw.approvals.models import ApprovalRecord, redact_args_preview
from mcpgw.approvals.webhook import WebhookNotifier
from mcpgw.creds.store import CredentialStore
from mcpgw.edge.errors import UpstreamError, UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.resilience import CircuitBreaker
from mcpgw.edge.upstream import create_upstream
from mcpgw.evidence.anchors import build_checkpoint_anchors
from mcpgw.evidence.canonical import hash_arguments
from mcpgw.evidence.keys import SigningKey, load_private_key
from mcpgw.evidence.store import EvidenceInput
from mcpgw.identity.auth import Authenticator, build_run_context
from mcpgw.identity.models import IdentityRecord, RunContext
from mcpgw.identity.oauth import OAuthVerifier
from mcpgw.identity.tokens import (
    JtiRevocationStore,
    MemoryJtiRevocationStore,
    resolve_run_token_secret,
    verify_run_token,
)
from mcpgw.inspect.arguments import inspect_arguments
from mcpgw.inspect.definition import inspect_definition, max_severity
from mcpgw.inspect.models import Finding, Severity
from mcpgw.inspect.results import DEFAULT_MAX_RESULT_CHARS, apply_result_inspection
from mcpgw.inspect.semantic import SemanticJudge, build_semantic_judge
from mcpgw.obs.langfuse import LangfuseExporter
from mcpgw.obs.telemetry import TelemetryManager
from mcpgw.policy.engine import (
    _loop_key,
    _run_budget_key,
    _tool_budget_key,
    consume_limits,
    evaluate_deep,
    evaluate_fast,
    evaluate_registration_quarantine,
    matches_rule,
    resolve_result_labels,
    resolve_tags,
)
from mcpgw.policy.loader import load_policy
from mcpgw.policy.models import Counters, Decision, Operation, Policy
from mcpgw.provenance.fingerprint import fingerprint_text
from mcpgw.provenance.flows import check_flow, check_fragmented_flow, extract_leaf_fields
from mcpgw.provenance.models import DeepFacts, FingerprintSet
from mcpgw.registry.config import (
    ApprovalsConfig,
    ControlConfig,
    CredentialsConfig,
    EvidenceConfig,
    FailureModesConfig,
    GatewayConfig,
    InspectionConfig,
    ObservabilityConfig,
    ResilienceConfig,
    RunsConfig,
    ServerConfig,
)
from mcpgw.registry.registry import UpstreamLike, UpstreamRegistry
from mcpgw.storage import (
    RedisCounterStore,
    RedisJtiRevocationStore,
    RedisLike,
    open_gateway_stores,
)


class _BoundedRunBuffer:
    """LRU + TTL bounded per-run in-memory deque buffer preventing unbounded retention."""

    def __init__(self, *, max_runs: int = 1024, ttl_s: float = 3600.0, max_items: int = 8) -> None:
        self._max_runs = max(1, max_runs)
        self._ttl_s = max(1.0, ttl_s)
        self._max_items = max(1, max_items)
        self._entries: OrderedDict[str, tuple[float, deque[str]]] = OrderedDict()

    def _evict(self, now: float) -> None:
        expired = [k for k, (exp, _) in self._entries.items() if exp <= now]
        for k in expired:
            self._entries.pop(k, None)
        while len(self._entries) > self._max_runs:
            self._entries.popitem(last=False)

    def append(self, run_id: str, value: str, *, max_items: int | None = None) -> None:
        now = time.monotonic()
        self._evict(now)
        existing = self._entries.pop(run_id, None)
        cap = max(1, max_items if max_items is not None else self._max_items)
        buf = existing[1] if existing is not None else deque(maxlen=cap)
        buf.append(value)
        self._entries[run_id] = (now + self._ttl_s, buf)
        self._evict(now)

    def get_list(self, run_id: str) -> list[str]:
        now = time.monotonic()
        item = self._entries.get(run_id)
        if item is None:
            return []
        exp, buf = item
        if exp <= now:
            self._entries.pop(run_id, None)
            return []
        self._entries.move_to_end(run_id)
        return list(buf)

    def clear(self) -> None:
        self._entries.clear()


logger = logging.getLogger("mcpgw.gateway")

_SINK_TAGS = frozenset({"egress", "write", "execute", "destructive"})
_EVIDENCE_BUFFER_MAX = 1000


def _error_result(text: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        is_error=True,
    )


def _format_denial(decision: Decision) -> str:
    if decision.rule_id:
        return f"[mcpgw] {decision.verdict}: {decision.reason} (rule {decision.rule_id})"
    return f"[mcpgw] {decision.verdict}: {decision.reason}"


def _format_approval_prompt(decision: Decision, record: ApprovalRecord) -> str:
    rule_part = f" (rule {decision.rule_id})" if decision.rule_id else ""
    return (
        f"[mcpgw] ask: {decision.reason}{rule_part} — approval required "
        f"(id={record.id}, expires={record.expires_at}). "
        f"Approve with: mcpgw approvals approve {record.id} --scope call and retry."
    )


def _meta_get_key(meta_obj: Any, key_name: str) -> str | None:
    if meta_obj is None:
        return None
    val: Any = None
    if isinstance(meta_obj, Mapping):
        val = meta_obj.get(key_name)
    else:
        with contextlib.suppress(Exception):
            val = dict(meta_obj).get(key_name)
        if val is None:
            extra = getattr(meta_obj, "model_extra", None)
            if isinstance(extra, Mapping):
                val = extra.get(key_name)
    return val.strip() if isinstance(val, str) and val.strip() else None


def _extract_client_run_id(
    ctx: ServerRequestContext[None],
    params_meta: Any = None,
) -> str | None:
    meta_run_id = _meta_get_key(params_meta, "mcpgw/run_id")
    if meta_run_id is not None:
        return meta_run_id
    ctx_req = getattr(ctx, "request_context", None)
    ctx_meta = getattr(ctx, "meta", None) or getattr(ctx_req, "meta", None)
    meta_ctx_run_id = _meta_get_key(ctx_meta, "mcpgw/run_id")
    if meta_ctx_run_id is not None:
        return meta_ctx_run_id
    if ctx.request is not None and hasattr(ctx.request, "headers"):
        hdr = ctx.request.headers.get("x-mcpgw-run-id")
        if isinstance(hdr, str) and hdr.strip():
            return hdr.strip()
    return None


def _extract_client_run_token(
    ctx: ServerRequestContext[None],
    params_meta: Any = None,
) -> str | None:
    tok = _meta_get_key(params_meta, "mcpgw/run_token")
    if tok is not None:
        return tok
    ctx_req = getattr(ctx, "request_context", None)
    ctx_meta = getattr(ctx, "meta", None) or getattr(ctx_req, "meta", None)
    tok = _meta_get_key(ctx_meta, "mcpgw/run_token")
    if tok is not None:
        return tok
    if ctx.request is not None and hasattr(ctx.request, "headers"):
        hdr = ctx.request.headers.get("x-mcpgw-run-token")
        if isinstance(hdr, str) and hdr.strip():
            return hdr.strip()
    return None


class _BearerAuthMiddleware:
    """Pure ASGI middleware enforcing API key or OAuth JWT Bearer auth on HTTP endpoints."""

    _PUBLIC_PATHS = frozenset({"/healthz", "/admin", "/admin/"})

    def __init__(self, app: ASGIApp, gateway: GatewayServer) -> None:
        self.app = app
        self.gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        req_path = str(scope.get("path", ""))
        if req_path in self._PUBLIC_PATHS or not self.gateway.requires_http_auth:
            await self.app(scope, receive, send)
            return

        auth_header: str | None = None
        for name_bytes, value_bytes in scope.get("headers", ()):
            if name_bytes.lower() == b"authorization":
                auth_header = value_bytes.decode("latin-1")
                break

        identity = await self.gateway.authenticator.authenticate_bearer_async(auth_header)
        if identity is None:
            await self.gateway.record_auth_failure(path=req_path)
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32001, "message": "Unauthorized: deny.auth"},
                    "id": None,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate", b"Bearer"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        scope["mcpgw_identity"] = identity
        await self.app(scope, receive, send)


def _resolve_policy_path(raw_path: str, config_dir: Path | None) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute() or candidate.exists() or config_dir is None:
        return candidate
    rel = config_dir / candidate
    if rel.exists():
        return rel
    return candidate


def _resolve_storage_path(raw_url: str, config_dir: Path | None) -> str:
    if raw_url.startswith("sqlite:///"):
        raw_path = raw_url[len("sqlite:///") :]
        p = Path(raw_path)
        if not p.is_absolute() and config_dir is not None:
            return str(config_dir / p)
        return str(p)
    return raw_url


@dataclass
class _CallTelemetryState:
    """Sanitized per-call metadata collected during ``_on_call_tool``."""

    identity: str = "anonymous"
    run_id: str | None = None
    server: str | None = None
    tool: str | None = None
    args_hash: str = ""
    decision: str = "allow"
    reason: str | None = None
    rule_id: str | None = None
    error_origin: str | None = None
    upstream_ms: float | None = None
    findings: list[str] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)


class GatewayServer:
    """Aggregating MCP gateway with policy, pins, provenance, approvals, resilience, and obs."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        policy: Policy | None = None,
        evidence: Any = None,
        pins: Any = None,
        runs: Any = None,
        approvals: Any = None,
        credentials: CredentialStore | None = None,
        redis_client: RedisLike | None = None,
        oauth: OAuthVerifier | None = None,
        run_token_secret: bytes | None = None,
        webhook: WebhookNotifier | None = None,
        signing_key: SigningKey | None = None,
        telemetry: TelemetryManager | None = None,
        langfuse: LangfuseExporter | None = None,
        config_dir: Path | None = None,
        cwd: Path | None = None,
    ) -> None:
        self.config = config
        self._connections: weakref.WeakSet[Any] = weakref.WeakSet()
        self._server_configs: dict[str, ServerConfig] = {s.alias: s for s in config.servers}
        self._control_cfg = config.control or ControlConfig()
        self._creds_cfg = config.credentials or CredentialsConfig()
        self._run_token_secret = (
            run_token_secret
            if run_token_secret is not None
            else resolve_run_token_secret(os.environ.get(self._control_cfg.run_token_secret_env))
        )

        resolved_oauth = oauth
        if resolved_oauth is None and config.oauth is not None:
            resolved_oauth = OAuthVerifier(
                audience=config.oauth.audience,
                issuer=config.oauth.issuer,
                jwks=config.oauth.jwks_static,
                jwks_url=config.oauth.jwks_url,
                allowed_algorithms=config.oauth.allowed_algorithms,
                groups_claim=config.oauth.groups_claim,
                default_groups=config.oauth.default_groups,
                jwks_cache_ttl_s=config.oauth.jwks_cache_ttl_s,
            )

        self.authenticator = Authenticator(config.identities, oauth=resolved_oauth)
        self._counters = Counters()
        self._transport_mode: Literal["stdio", "http"] = "stdio"

        self._config_dir = config_dir
        self._policy_path: Path | None = (
            _resolve_policy_path(config.policy_file, config_dir) if config.policy_file else None
        )
        self._policy_mtime_ns: int | None = (
            self._policy_path.stat().st_mtime_ns
            if self._policy_path is not None and self._policy_path.is_file()
            else None
        )
        if policy is not None:
            self.policy = policy
        elif self._policy_path is not None:
            self.policy = load_policy(self._policy_path)
        else:
            self.policy = Policy(version=1, policy_version="0" * 12, default_decision="deny")

        resolved_storage = _resolve_storage_path(config.storage.url, config_dir)
        runs_cfg = config.runs or RunsConfig()
        self._runs_cfg = runs_cfg
        self._inspection_cfg = config.inspection or InspectionConfig()
        self._failure_modes = config.failure_modes or FailureModesConfig()
        self._approvals_cfg = config.approvals or ApprovalsConfig()
        self._resilience_cfg = config.resilience or ResilienceConfig()
        self._evidence_cfg = config.evidence or EvidenceConfig()
        self._obs_cfg = config.observability or ObservabilityConfig()

        self._fragment_fallback = _BoundedRunBuffer(
            max_runs=1024,
            ttl_s=runs_cfg.ttl_s,
            max_items=runs_cfg.fragment_buffer_calls,
        )
        self._semantic_excerpts = _BoundedRunBuffer(
            max_runs=1024,
            ttl_s=min(runs_cfg.ttl_s, runs_cfg.idle_window_s),
            max_items=8,
        )

        stores = open_gateway_stores(
            config,
            resolved_storage_url=resolved_storage,
            redis_client=redis_client,
        )
        self._jti_revocations: JtiRevocationStore
        if stores.jti_revocations is not None:
            self._jti_revocations = stores.jti_revocations
        elif redis_client is not None:
            self._jti_revocations = RedisJtiRevocationStore(redis_client)
        else:
            self._jti_revocations = MemoryJtiRevocationStore()
        self._owns_evidence = evidence is None
        if evidence is not None:
            stores.evidence.close()
            self.evidence: Any = evidence
        else:
            self.evidence = stores.evidence

        self._owns_pins = pins is None
        if pins is not None:
            stores.pins.close()
            self.pins: Any = pins
        else:
            self.pins = stores.pins

        self._owns_runs = runs is None
        if runs is not None:
            stores.runs.close()
            self.runs: Any = runs
        else:
            self.runs = stores.runs

        self._owns_approvals = approvals is None
        if approvals is not None:
            stores.approvals.close()
            self.approvals: Any = approvals
        else:
            self.approvals = stores.approvals

        self._owns_credentials = credentials is None
        if credentials is not None:
            stores.credentials.close()
            self.credentials = credentials
        else:
            self.credentials = stores.credentials

        self._shared_counters: RedisCounterStore | None = stores.counters
        if self._shared_counters is None and redis_client is not None:
            self._shared_counters = RedisCounterStore(redis_client)

        self._signing_key: SigningKey | None = signing_key
        if self._signing_key is None and self._evidence_cfg.signing_key_path:
            key_path = _resolve_policy_path(self._evidence_cfg.signing_key_path, config_dir)
            passphrase = (
                os.environ.get(self._evidence_cfg.signing_passphrase_env)
                if self._evidence_cfg.signing_passphrase_env
                else None
            )
            self._signing_key = load_private_key(
                key_path,
                passphrase=passphrase,
                key_id=self._evidence_cfg.signing_key_id,
            )

        self._owns_telemetry = telemetry is None
        self._telemetry = (
            telemetry
            if telemetry is not None
            else TelemetryManager(
                service_name=self._obs_cfg.service_name,
                enabled=self._obs_cfg.otel_enabled,
            )
        )
        self._owns_langfuse = langfuse is None
        self._langfuse: LangfuseExporter | None = langfuse
        if self._langfuse is None and self._obs_cfg.langfuse_enabled:
            pub = os.environ.get(self._obs_cfg.langfuse_public_key_env, "")
            sec = os.environ.get(self._obs_cfg.langfuse_secret_key_env, "")
            host = (
                (self._obs_cfg.langfuse_host or "").strip()
                or os.environ.get(self._obs_cfg.langfuse_base_url_env, "").strip()
                or os.environ.get("LANGFUSE_HOST", "").strip()
                or "https://cloud.langfuse.com"
            )
            if pub and sec:
                self._langfuse = LangfuseExporter(
                    host=host,
                    public_key=pub,
                    secret_key=sec,
                    service_name=self._obs_cfg.service_name,
                    batch_size=self._obs_cfg.batch_size,
                )
            else:
                logger.warning(
                    "Langfuse enabled in config, but credentials missing in env (%s/%s)",
                    self._obs_cfg.langfuse_public_key_env,
                    self._obs_cfg.langfuse_secret_key_env,
                )

        self._checkpoint_anchors = build_checkpoint_anchors(
            self._evidence_cfg.checkpoint_anchors,
            config_dir=config_dir,
        )
        self._semantic_judge: SemanticJudge | None = build_semantic_judge(
            enabled=self._inspection_cfg.semantic_judge_enabled,
            endpoint=self._inspection_cfg.semantic_judge_endpoint,
            model=self._inspection_cfg.semantic_judge_model,
            api_key_env=self._inspection_cfg.semantic_judge_api_key_env,
            threshold=self._inspection_cfg.semantic_judge_threshold,
            timeout_s=self._inspection_cfg.semantic_judge_timeout_s,
            ssrf_protection=self._inspection_cfg.semantic_judge_ssrf_protection,
            allow_private_networks=self._inspection_cfg.semantic_judge_allow_private_networks,
            allow_loopback=self._inspection_cfg.semantic_judge_allow_loopback,
        )
        upstreams = {
            server_cfg.alias: create_upstream(
                server_cfg,
                cwd=cwd,
                credentials=self.credentials,
                on_security_event=self._on_upstream_security_event,
            )
            for server_cfg in config.servers
        }
        self.registry = UpstreamRegistry(
            upstreams,
            on_catalog_changed=self._broadcast_tools_changed,
            on_tools_observed=self._reconcile_pins,
            is_upstream_blocked=self._is_circuit_open,
        )
        self._subscription_bus = InMemorySubscriptionBus()
        self.server: Server[None] = Server(
            "mcpgw",
            version=__version__,
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
            on_list_resources=self._on_list_resources,
            on_read_resource=self._on_read_resource,
            on_list_prompts=self._on_list_prompts,
            on_get_prompt=self._on_get_prompt,
            on_subscriptions_listen=ListenHandler(self._subscription_bus),
        )
        self._refresh_task: asyncio.Task[None] | None = None
        self._health_task: asyncio.Task[None] | None = None
        self._checkpoint_task: asyncio.Task[None] | None = None
        self._langfuse_flush_task: asyncio.Task[None] | None = None
        self._policy_watch_task: asyncio.Task[None] | None = None
        self._checkpoint_lock = asyncio.Lock()
        self._approval_created_at: dict[str, float] = {}
        self._webhook: WebhookNotifier | None = webhook
        if self._webhook is None and self._approvals_cfg.webhook_url:
            self._webhook = WebhookNotifier(
                self._approvals_cfg.webhook_url,
                timeout_s=self._approvals_cfg.webhook_timeout_s,
                max_retries=self._approvals_cfg.webhook_max_retries,
            )
        self._evidence_buffer: deque[EvidenceInput] = deque(maxlen=_EVIDENCE_BUFFER_MAX)
        self._breakers: dict[str, CircuitBreaker] = {
            server_cfg.alias: CircuitBreaker(
                failure_threshold=self._resilience_cfg.failure_threshold,
                failure_window_s=self._resilience_cfg.failure_window_s,
                recovery_timeout_s=self._resilience_cfg.recovery_timeout_s,
            )
            for server_cfg in config.servers
        }

    def _is_circuit_open(self, alias: str) -> bool:
        breaker = self._breakers.get(alias)
        return breaker is not None and breaker.is_open

    def get_breaker(self, alias: str) -> CircuitBreaker:
        """Return (or lazily create) the circuit breaker for ``alias``."""
        breaker = self._breakers.get(alias)
        if breaker is None:
            breaker = CircuitBreaker(
                failure_threshold=self._resilience_cfg.failure_threshold,
                failure_window_s=self._resilience_cfg.failure_window_s,
                recovery_timeout_s=self._resilience_cfg.recovery_timeout_s,
            )
            self._breakers[alias] = breaker
        return breaker

    @property
    def evidence_buffer_size(self) -> int:
        """Number of evidence entries queued locally while SQLite was unavailable."""
        return len(self._evidence_buffer)

    @property
    def telemetry(self) -> TelemetryManager:
        """Return the active OpenTelemetry manager for spans and metrics."""
        return self._telemetry

    @property
    def langfuse(self) -> LangfuseExporter | None:
        """Return the configured Langfuse exporter, if any."""
        return self._langfuse

    @property
    def signing_key(self) -> SigningKey | None:
        """Return the configured Ed25519 signing key, if any."""
        return self._signing_key

    async def _maybe_checkpoint(self, *, force: bool = False) -> None:
        """Create a signed evidence checkpoint and publish to external anchors."""
        if self._signing_key is None:
            return
        async with self._checkpoint_lock:
            try:
                if (
                    force
                    or self.evidence.pending_checkpoint_count_sync()
                    >= self._evidence_cfg.checkpoint_every_n
                ):
                    cp = await self.evidence.create_checkpoint(self._signing_key)
                    if cp is not None and self._checkpoint_anchors:
                        for anchor in self._checkpoint_anchors:
                            try:
                                await anchor.publish(cp)
                            except Exception as anc_exc:
                                logger.warning("External checkpoint anchor failed: %s", anc_exc)
            except (sqlite3.Error, OSError) as exc:
                logger.warning("Evidence checkpoint write error: %s", exc)

    async def _on_upstream_security_event(self, alias: str, kind: str, detail: str) -> None:
        """Record upstream-initiated sampling/elicitation attempts in the evidence log."""
        reason = (
            "deny.sampling_blocked"
            if kind == "sampling/createMessage"
            else "deny.elicitation_blocked"
        )
        self._telemetry.record_decision(decision="deny", reason=reason, mode=self.config.mode)
        with contextlib.suppress(sqlite3.Error, OSError):
            await self.evidence.append(
                EvidenceInput(
                    kind="call",
                    identity="upstream",
                    server=alias,
                    tool=kind,
                    findings=[detail],
                    decision="deny",
                    reason=reason,
                    policy_version=self.policy.policy_version,
                    mode=self.config.mode,
                )
            )

    async def reload_policy(self, *, actor: str = "reload") -> str:
        """Atomically reload ``policy_file`` without restarting the gateway."""
        if self._policy_path is None:
            raise ValueError("No policy_file configured")
        new_policy = load_policy(self._policy_path)
        old_ver = self.policy.policy_version
        self.policy = new_policy
        with contextlib.suppress(OSError):
            self._policy_mtime_ns = self._policy_path.stat().st_mtime_ns
        if old_ver != new_policy.policy_version:
            with contextlib.suppress(sqlite3.Error, OSError):
                await self.evidence.append(
                    EvidenceInput(
                        kind="admin",
                        identity=actor,
                        decision="allow",
                        reason="policy.reloaded",
                        findings=[f"old:{old_ver}", f"new:{new_policy.policy_version}"],
                        policy_version=new_policy.policy_version,
                        mode=self.config.mode,
                    )
                )
            await self._broadcast_tools_changed()
        return new_policy.policy_version

    @property
    def requires_http_auth(self) -> bool:
        """Return True when HTTP requests require Bearer API key authentication."""
        return self.authenticator.has_api_keys or self.config.mode != "off"

    async def record_auth_failure(self, *, path: str | None = None) -> None:
        """Append an anonymous deny.auth evidence record without logging any secrets."""
        clean_path: str | None = None
        if isinstance(path, str):
            sanitized = "".join(ch for ch in path.strip() if 32 <= ord(ch) < 127)
            if sanitized:
                clean_path = sanitized[:200]
        self._telemetry.record_error(origin="auth", code="deny.auth")
        self._telemetry.record_decision(
            decision="deny",
            reason="deny.auth",
            mode=self.config.mode,
        )
        entry = EvidenceInput(
            kind="call",
            identity="anonymous",
            tool=clean_path,
            decision="deny",
            reason="deny.auth",
            policy_version=None if self.config.mode == "off" else self.policy.policy_version,
            mode=self.config.mode,
        )
        with contextlib.suppress(sqlite3.Error, OSError):
            await self.evidence.append(entry)
            await self._maybe_checkpoint()

    def _track_session(self, ctx: ServerRequestContext[None]) -> None:
        conn = getattr(ctx.session, "_connection", None)
        if conn is not None:
            self._connections.add(conn)

    def _resolve_identity(self, ctx: ServerRequestContext[None]) -> IdentityRecord:
        if ctx.request is not None and hasattr(ctx.request, "scope"):
            scope_ident = ctx.request.scope.get("mcpgw_identity")
            if isinstance(scope_ident, IdentityRecord):
                return scope_ident
            if self.requires_http_auth:
                return IdentityRecord(id="anonymous", groups=frozenset(), auth_type="api_key")
            return self.authenticator.resolve_stdio_identity()
        return self.authenticator.resolve_stdio_identity()

    async def _resolve_context(
        self,
        ctx: ServerRequestContext[None],
        *,
        params_meta: Any = None,
        increment_call: bool = False,
    ) -> tuple[RunContext, bool]:
        """Resolve IdentityRecord and run binding (strong token, medium run_id, or weak)."""
        identity = self._resolve_identity(ctx)
        req_id = str(ctx.request_id) if ctx.request_id is not None else None
        raw_run_token = _extract_client_run_token(ctx, params_meta)
        if raw_run_token is not None:
            if isinstance(self._jti_revocations, RedisJtiRevocationStore):
                token_claims = await asyncio.to_thread(
                    verify_run_token,
                    raw_run_token,
                    self._run_token_secret,
                    expected_identity=identity.id,
                    revocation_store=self._jti_revocations,
                )
            else:
                token_claims = verify_run_token(
                    raw_run_token,
                    self._run_token_secret,
                    expected_identity=identity.id,
                    revocation_store=self._jti_revocations,
                )
        else:
            token_claims = None
        client_run_id = (
            token_claims.run_id
            if token_claims is not None
            else _extract_client_run_id(ctx, params_meta)
        )
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = (
            "strong" if token_claims is not None else None
        )

        if self.config.mode == "off":
            off_binding: Literal["strong", "medium", "none"] = (
                "strong" if token_claims is not None else ("medium" if client_run_id else "none")
            )
            return (
                build_run_context(
                    identity,
                    request_id=req_id,
                    run_id=client_run_id,
                    binding=off_binding,
                ),
                False,
            )

        try:
            run_id, resolved_binding = await self.runs.resolve_run(
                identity.id,
                client_run_id=client_run_id,
                idle_window_s=self._runs_cfg.idle_window_s,
                ttl_s=self._runs_cfg.ttl_s,
                increment_call=increment_call,
                forced_binding=forced_binding,
            )
            return (
                build_run_context(
                    identity,
                    request_id=req_id,
                    run_id=run_id,
                    binding=resolved_binding,
                ),
                False,
            )
        except Exception as exc:
            logger.warning("RunStore unavailable during run resolution: %s", exc)
            fallback_id = client_run_id or f"degraded-{uuid.uuid4().hex[:12]}"
            fallback_binding: Literal["strong", "medium", "weak"] = (
                "strong" if token_claims is not None else ("medium" if client_run_id else "weak")
            )
            return (
                build_run_context(
                    identity,
                    request_id=req_id,
                    run_id=fallback_id,
                    binding=fallback_binding,
                ),
                True,
            )

    async def _eval_fast_with_limits(
        self,
        run_ctx: RunContext,
        op: Operation,
        *,
        mode: Literal["off", "audit", "enforce"],
    ) -> Decision:
        if self._shared_counters is None:
            now = time.monotonic()
            decision = evaluate_fast(
                self.policy,
                run_ctx,
                op,
                self._counters,
                mode=mode,
                now=now,
            )
            self._counters = consume_limits(
                self.policy,
                run_ctx,
                op,
                self._counters,
                now=now,
            )
            return decision

        now = time.time()
        snapshot = self._counters
        matching_limits = [
            lim for lim in self.policy.limits if matches_rule(lim.match, run_ctx, op)
        ]
        for lim in matching_limits:
            rk = _run_budget_key(run_ctx, lim.id)
            tk = _tool_budget_key(run_ctx, op, lim.id)
            lk = _loop_key(run_ctx, op, lim.id)
            rc, tc, ts_list = await asyncio.to_thread(
                self._shared_counters.get_snapshot,
                scope_key=rk,
                tool_key=tk,
                sig_key=lk,
            )
            snapshot = (
                snapshot.with_run_count(rk, rc)
                .with_tool_count(tk, tc)
                .with_loop_timestamps(lk, ts_list)
            )
        decision = evaluate_fast(
            self.policy,
            run_ctx,
            op,
            snapshot,
            mode=mode,
            now=now,
        )
        self._counters = consume_limits(self.policy, run_ctx, op, snapshot, now=now)
        if decision.verdict != "deny":
            for lim in matching_limits:
                await asyncio.to_thread(
                    self._shared_counters.increment,
                    scope_key=_run_budget_key(run_ctx, lim.id),
                    tool_key=_tool_budget_key(run_ctx, op, lim.id),
                    sig_key=_loop_key(run_ctx, op, lim.id),
                    now=now,
                )
        return decision

    def _effective_tags(self, alias: str, original_tool: str) -> frozenset[str]:
        server_cfg = self._server_configs.get(alias)
        server_tags = frozenset(server_cfg.tags) if server_cfg is not None else frozenset()
        return server_tags | resolve_tags(self.policy, alias, original_tool)

    def _tier_is_closed(self, trust_tier: str) -> bool:
        if trust_tier == "high":
            return self._failure_modes.high == "closed"
        if trust_tier == "medium":
            return self._failure_modes.medium == "closed"
        return self._failure_modes.low == "closed"

    def _should_fail_closed(self, trust_tier: str, tags: frozenset[str]) -> bool:
        if tags & _SINK_TAGS:
            return True
        return self._tier_is_closed(trust_tier)

    async def _broadcast_tools_changed(self) -> None:
        with contextlib.suppress(Exception):
            await self._subscription_bus.publish(ToolsListChanged())
        for conn in list(self._connections):
            try:
                session = ServerSession(cast(Any, None), conn)
                await session.send_tool_list_changed()
            except Exception as exc:
                logger.debug("Failed sending tools/list_changed to session: %s", exc)

    async def _reconcile_pins(self, tools_by_alias: dict[str, list[types.Tool]]) -> bool:
        """Inspect and reconcile upstream tool definitions against the pin store."""
        if self.config.mode == "off":
            return False

        pins_cfg = self.config.pins
        first_seen_mode = pins_cfg.first_seen if pins_cfg is not None else "tofu"
        quarantine_sev = pins_cfg.quarantine_severity if pins_cfg is not None else "high"
        policy_ver = self.policy.policy_version
        state_changed = False

        for alias in sorted(tools_by_alias):
            server_cfg = self._server_configs.get(alias)
            trust_tier = server_cfg.trust_tier if server_cfg is not None else "medium"
            for tool in tools_by_alias[alias]:
                findings = inspect_definition(tool)
                for df in findings:
                    self._telemetry.record_inspector_hit(
                        inspector="definition",
                        rule_id=df.rule_id,
                        severity=df.severity,
                    )
                max_sev = max_severity(findings)
                pol_quarantine, pol_rule_id = evaluate_registration_quarantine(
                    self.policy,
                    server=alias,
                    tool=tool.name,
                    trust_tier=trust_tier,
                    definition_severity=max_sev,
                )
                res = self.pins.reconcile(
                    alias,
                    tool,
                    first_seen_mode=first_seen_mode,
                    finding_severity=max_sev,
                    quarantine_severity=quarantine_sev,
                    force_quarantine=pol_quarantine,
                )
                if res.action in ("pinned_new", "quarantined_new", "quarantined_changed"):
                    state_changed = True
                    finding_ids = [f"{f.severity}:{f.rule_id}" for f in findings] or None
                    if res.action == "pinned_new":
                        decision_str = "allow"
                        reason_str = "pin.tofu"
                    elif res.action == "quarantined_new":
                        decision_str = "quarantine"
                        reason_str = (
                            "pin.quarantined_inspector" if max_sev is not None else "pin.hold"
                        )
                    else:
                        decision_str = "quarantine"
                        reason_str = "deny.pin_mismatch"
                        logger.warning(
                            "Quarantined changed tool %s__%s:\n%s",
                            alias,
                            tool.name,
                            res.diff_text or "",
                        )
                    with contextlib.suppress(sqlite3.Error, OSError):
                        await self.evidence.append(
                            EvidenceInput(
                                kind="refresh",
                                identity="system",
                                server=alias,
                                tool=tool.name,
                                findings=finding_ids,
                                decision=decision_str,
                                reason=reason_str,
                                rule_id=pol_rule_id,
                                policy_version=policy_ver,
                                mode=self.config.mode,
                            )
                        )
                        await self._maybe_checkpoint()
        return state_changed

    async def _on_list_tools(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        self._track_session(ctx)
        all_tools = list(self.registry.catalog.tools)
        if self.config.mode == "off":
            return types.ListToolsResult(tools=all_tools)

        run_ctx, _ = await self._resolve_context(
            ctx,
            params_meta=params.meta if params is not None else None,
            increment_call=False,
        )
        visible: list[types.Tool] = []
        for tool in all_tools:
            resolved = self.registry.resolve(tool.name)
            if resolved is None:
                continue
            alias, original_tool = resolved
            if self._is_circuit_open(alias):
                continue
            pin = self.pins.get_pin(alias, original_tool)
            if self.config.mode == "enforce" and pin is not None and pin.status != "pinned":
                continue

            server_cfg = self._server_configs.get(alias)
            trust_tier = server_cfg.trust_tier if server_cfg is not None else "medium"
            tags = self._effective_tags(alias, original_tool)
            def_sev = cast(Severity | None, pin.last_finding_severity if pin else None)
            op = Operation(
                method="tools/list",
                server=alias,
                tool=original_tool,
                tags=tags,
                trust_tier=trust_tier,
                definition_severity=def_sev,
            )
            try:
                decision = evaluate_fast(
                    self.policy,
                    run_ctx,
                    op,
                    mode=self.config.mode,
                )
            except Exception as exc:
                logger.warning("Policy error during tools/list for %s: %s", tool.name, exc)
                if self._tier_is_closed(trust_tier):
                    continue
                visible.append(tool)
                continue
            if decision.verdict in ("allow", "ask"):
                visible.append(tool)
        return types.ListToolsResult(tools=visible)

    async def _record_call(
        self,
        *,
        run_ctx: RunContext,
        server: str | None,
        tool: str | None,
        args_hash: str,
        labels: list[str] | None,
        findings: list[str] | None,
        decision: str | None,
        reason: str | None,
        rule_id: str | None,
        policy_version: str | None,
        mode: str,
        would_deny: bool,
        start_time: float,
        trust_tier: str = "medium",
        telemetry_state: _CallTelemetryState | None = None,
    ) -> bool:
        """Append evidence record; returns False iff store failed and trust tier is fail-closed."""
        if telemetry_state is not None:
            telemetry_state.decision = decision or ("off" if mode == "off" else "allow")
            telemetry_state.reason = reason
            telemetry_state.rule_id = rule_id
            if labels:
                telemetry_state.labels = list(labels)
            if findings:
                telemetry_state.findings = list(findings)
        latency_ms = (time.perf_counter() - start_time) * 1000.0
        entry = EvidenceInput(
            kind="call",
            request_id=run_ctx.request_id,
            run_id=run_ctx.run_id,
            binding=run_ctx.binding,
            identity=run_ctx.identity,
            server=server,
            tool=tool,
            args_hash=args_hash,
            labels=labels,
            findings=findings,
            decision=decision,
            reason=reason,
            rule_id=rule_id,
            policy_version=policy_version,
            mode=mode,
            would_deny=would_deny,
            latency_ms=latency_ms,
        )
        try:
            while self._evidence_buffer:
                buffered = self._evidence_buffer[0]
                await self.evidence.append(buffered)
                self._evidence_buffer.popleft()
            await self.evidence.append(entry)
            await self._maybe_checkpoint()
            return True
        except (sqlite3.Error, OSError) as exc:
            logger.warning("EvidenceStore write error (%s/%s): %s", server, tool, exc)
            if self._tier_is_closed(trust_tier):
                if telemetry_state is not None:
                    telemetry_state.decision = "error"
                    telemetry_state.reason = "error.failclosed"
                    telemetry_state.error_origin = "evidence_store"
                return False
            self._evidence_buffer.append(entry)
            return True

    async def _call_upstream_resilient(
        self,
        *,
        alias: str,
        upstream: UpstreamLike,
        original_tool: str,
        arguments: dict[str, Any],
        meta_dict: dict[str, Any] | None,
        is_idempotent: bool,
    ) -> tuple[types.CallToolResult, list[str]]:
        """Invoke upstream with per-server circuit breaker and idempotent retries."""
        breaker = self.get_breaker(alias)
        max_attempts = 1 + (self._resilience_cfg.max_retries if is_idempotent else 0)
        backoff = self._resilience_cfg.retry_backoff_s
        notes: list[str] = []

        for attempt in range(max_attempts):
            allowed, cb_state = breaker.before_call()
            if not allowed:
                raise UpstreamUnavailable(f"Upstream '{alias}' circuit breaker is {cb_state}")

            try:
                result = await upstream.call_tool(
                    original_tool,
                    arguments,
                    meta=meta_dict,
                    timeout=upstream.timeout_s,
                )
            except (UpstreamTimeout, UpstreamUnavailable, UpstreamError):
                opened = breaker.record_failure()
                if opened:
                    notes.append("circuit:opened")
                if attempt + 1 < max_attempts and breaker.state != "open":
                    notes.append(f"retry:{attempt + 1}")
                    await asyncio.sleep(backoff)
                    backoff *= 2.0
                    continue
                raise

            if result.is_error and self._resilience_cfg.count_tool_errors:
                opened = breaker.record_failure()
                if opened:
                    notes.append("circuit:opened")
                if attempt + 1 < max_attempts and breaker.state != "open":
                    notes.append(f"retry:{attempt + 1}")
                    await asyncio.sleep(backoff)
                    backoff *= 2.0
                    continue
                return result, notes

            recovered = breaker.record_success()
            if recovered:
                notes.append("circuit:closed")
            return result, notes

        raise UpstreamUnavailable(f"Upstream '{alias}' retries exhausted")

    def _record_approval_wait(self, apr_rec: ApprovalRecord, *, outcome: str) -> None:
        created_pc = self._approval_created_at.pop(apr_rec.id, None)
        if created_pc is not None:
            wait_ms = max(0.0, (time.perf_counter() - created_pc) * 1000.0)
        elif apr_rec.decided_at:
            try:
                decided_ts = datetime.fromisoformat(apr_rec.decided_at).timestamp()
                wait_ms = max(0.0, (time.time() - decided_ts) * 1000.0)
            except ValueError:
                wait_ms = 0.0
        else:
            wait_ms = 0.0
        self._telemetry.record_approval_wait(
            wait_ms=wait_ms,
            scope=apr_rec.scope or "call",
            outcome=outcome,
        )

    async def _on_call_tool(
        self,
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        t0 = time.perf_counter()
        wall_start = time.time()
        state = _CallTelemetryState(tool=params.name)
        mode = self.config.mode

        with self._telemetry.start_span(
            "mcpgw.tools.call",
            attributes={"mcpgw.mode": mode, "mcpgw.tool": params.name},
        ) as root_span:
            try:
                return await self._execute_call_tool(
                    ctx,
                    params,
                    start_time=t0,
                    state=state,
                )
            except Exception as exc:
                state.decision = "error"
                state.reason = "error.internal"
                state.error_origin = state.error_origin or "gateway"
                self._telemetry.mark_error(root_span, f"error.internal:{type(exc).__name__}")
                raise
            finally:
                total_ms = (time.perf_counter() - t0) * 1000.0
                gateway_ms = max(0.0, total_ms - (state.upstream_ms or 0.0))
                self._telemetry.set_span_attributes(
                    root_span,
                    {
                        "mcpgw.identity": state.identity,
                        "mcpgw.run_id": state.run_id,
                        "mcpgw.server": state.server,
                        "mcpgw.tool": state.tool,
                        "mcpgw.args_hash": state.args_hash,
                        "mcpgw.decision": state.decision,
                        "mcpgw.reason": state.reason,
                        "mcpgw.rule_id": state.rule_id,
                    },
                )
                if state.decision in ("deny", "error"):
                    self._telemetry.mark_error(root_span, state.reason or state.decision)
                self._telemetry.record_tool_call(
                    server=state.server or "unknown",
                    tool=state.tool or params.name,
                )
                self._telemetry.record_decision(
                    decision=state.decision,
                    reason=state.reason or "none",
                    mode=mode,
                )
                self._telemetry.record_latencies(
                    gateway_ms=gateway_ms,
                    upstream_ms=state.upstream_ms,
                    mode=mode,
                    decision=state.decision,
                    server=state.server,
                    tool=state.tool,
                )
                if state.error_origin:
                    self._telemetry.record_error(
                        origin=state.error_origin,
                        code=state.reason or "error",
                    )
                if self._langfuse is not None:
                    wall_end = time.time()
                    span_label = (
                        f"tools/call:{state.server}.{state.tool}"
                        if state.server
                        else f"tools/call:{state.tool or params.name}"
                    )
                    try:
                        await self._langfuse.record_call_span(
                            run_id=state.run_id,
                            identity=state.identity,
                            name=span_label,
                            start_epoch_s=wall_start,
                            end_epoch_s=wall_end,
                            metadata={
                                "server": state.server,
                                "tool": state.tool,
                                "args_hash": state.args_hash,
                                "mode": mode,
                                "decision": state.decision,
                                "reason": state.reason,
                                "rule_id": state.rule_id,
                                "labels": state.labels,
                                "findings": state.findings,
                                "gateway_ms": round(gateway_ms, 3),
                                "upstream_ms": (
                                    round(state.upstream_ms, 3)
                                    if state.upstream_ms is not None
                                    else None
                                ),
                            },
                            is_error=state.decision in ("deny", "error"),
                            status_message=state.reason,
                        )
                    except Exception as exc:
                        logger.warning("Langfuse span recording failed: %s", exc)

    async def _execute_call_tool(
        self,
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
        *,
        start_time: float,
        state: _CallTelemetryState,
    ) -> types.CallToolResult:
        t0 = start_time
        self._track_session(ctx)
        run_ctx, run_store_degraded = await self._resolve_context(
            ctx,
            params_meta=params.meta,
            increment_call=True,
        )
        arguments = dict(params.arguments or {})
        args_hash = hash_arguments(arguments)
        mode = self.config.mode
        policy_ver = None if mode == "off" else self.policy.policy_version

        state.identity = run_ctx.identity
        state.run_id = run_ctx.run_id
        state.args_hash = args_hash

        resolved = self.registry.resolve(params.name)
        if resolved is None:
            await self._record_call(
                run_ctx=run_ctx,
                server=None,
                tool=params.name,
                args_hash=args_hash,
                labels=None,
                findings=None,
                decision="deny",
                reason="deny.unknown_tool",
                rule_id=None,
                policy_version=policy_ver,
                mode=mode,
                would_deny=False,
                start_time=t0,
                telemetry_state=state,
            )
            return _error_result("[mcpgw] deny: deny.unknown_tool")

        alias, original_tool = resolved
        state.server = alias
        state.tool = original_tool
        upstream = self.registry.upstreams.get(alias)
        if upstream is None:
            state.error_origin = "upstream"
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                labels=None,
                findings=None,
                decision="error",
                reason="error.upstream_unavailable",
                rule_id=None,
                policy_version=policy_ver,
                mode=mode,
                would_deny=False,
                start_time=t0,
                telemetry_state=state,
            )
            return _error_result("[mcpgw] error: error.upstream_unavailable")

        decision: Decision | None = None
        pin_would_deny = False
        run_labels_set: frozenset[str] = frozenset()
        findings_list: list[str] = []
        server_cfg = self._server_configs.get(alias)
        trust_tier = server_cfg.trust_tier if server_cfg is not None else "medium"
        tags = self._effective_tags(alias, original_tool)
        op: Operation | None = None

        if mode != "off":
            pin = self.pins.get_pin(alias, original_tool)
            if pin is not None and pin.status != "pinned":
                if mode == "enforce":
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        labels=None,
                        findings=[f"pin_status:{pin.status}"],
                        decision="deny",
                        reason="deny.pin_mismatch",
                        rule_id=None,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                        trust_tier=trust_tier,
                        telemetry_state=state,
                    )
                    return _error_result("[mcpgw] deny: deny.pin_mismatch")
                findings_list.append(f"pin_status:{pin.status}")
                pin_would_deny = True

            def_sev = cast(Severity | None, pin.last_finding_severity if pin else None)
            op = Operation(
                method="tools/call",
                server=alias,
                tool=original_tool,
                tags=tags,
                trust_tier=trust_tier,
                definition_severity=def_sev,
                args_hash=args_hash,
            )
            with self._telemetry.start_span(
                "mcpgw.policy",
                attributes={
                    "mcpgw.phase": "fast",
                    "mcpgw.server": alias,
                    "mcpgw.tool": original_tool,
                },
            ) as pol_span:
                try:
                    decision = await self._eval_fast_with_limits(run_ctx, op, mode=mode)
                except Exception as exc:
                    logger.warning(
                        "Fast-path policy error for %s.%s: %s", alias, original_tool, exc
                    )
                    self._telemetry.mark_error(pol_span, "policy_engine_unavailable")
                    findings_list.append("policy_engine_unavailable")
                    if mode == "enforce" and self._tier_is_closed(trust_tier):
                        state.error_origin = "policy"
                        await self._record_call(
                            run_ctx=run_ctx,
                            server=alias,
                            tool=original_tool,
                            args_hash=args_hash,
                            labels=None,
                            findings=findings_list,
                            decision="error",
                            reason="error.failclosed",
                            rule_id=None,
                            policy_version=policy_ver,
                            mode=mode,
                            would_deny=False,
                            start_time=t0,
                            trust_tier=trust_tier,
                            telemetry_state=state,
                        )
                        return _error_result("[mcpgw] error: error.failclosed")
                    decision = Decision(
                        verdict="allow",
                        reason="allow.failopen",
                        rule_id=None,
                        would_deny=False,
                    )
                else:
                    self._telemetry.set_span_attributes(
                        pol_span,
                        {
                            "mcpgw.decision": decision.verdict,
                            "mcpgw.reason": decision.reason,
                            "mcpgw.rule_id": decision.rule_id,
                        },
                    )

            if decision.verdict == "deny":
                await self._record_call(
                    run_ctx=run_ctx,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    labels=None,
                    findings=findings_list or None,
                    decision="deny",
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    policy_version=policy_ver,
                    mode=mode,
                    would_deny=False,
                    start_time=t0,
                    trust_tier=trust_tier,
                    telemetry_state=state,
                )
                return _error_result(_format_denial(decision))

            if run_store_degraded:
                findings_list.append("run_store_unavailable")
                if mode == "enforce" and self._should_fail_closed(trust_tier, tags):
                    state.error_origin = "run_store"
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        labels=None,
                        findings=findings_list,
                        decision="error",
                        reason="error.failclosed",
                        rule_id=None,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                        trust_tier=trust_tier,
                        telemetry_state=state,
                    )
                    return _error_result("[mcpgw] error: error.failclosed")

            run_prov = None
            if decision.needs_inspection or bool(tags & _SINK_TAGS):
                with self._telemetry.start_span(
                    "mcpgw.inspect",
                    attributes={"mcpgw.phase": "request", "mcpgw.server": alias},
                ) as insp_span:
                    arg_findings: list[Finding] = inspect_arguments(
                        arguments,
                        max_arg_chars=self._inspection_cfg.max_arg_chars,
                    )
                    for af in arg_findings:
                        findings_list.append(f"{af.severity}:{af.rule_id}")
                        self._telemetry.record_inspector_hit(
                            inspector="argument",
                            rule_id=af.rule_id,
                            severity=af.severity,
                        )

                    if run_ctx.run_id is not None and not run_store_degraded:
                        try:
                            run_prov = await self.runs.get_run_provenance(run_ctx.run_id)
                        except Exception as exc:
                            logger.warning(
                                "RunStore read error for run_id=%s: %s", run_ctx.run_id, exc
                            )
                            run_store_degraded = True
                            findings_list.append("run_store_unavailable")
                            if mode == "enforce" and self._should_fail_closed(trust_tier, tags):
                                state.error_origin = "run_store"
                                self._telemetry.mark_error(insp_span, "run_store_unavailable")
                                await self._record_call(
                                    run_ctx=run_ctx,
                                    server=alias,
                                    tool=original_tool,
                                    args_hash=args_hash,
                                    labels=None,
                                    findings=findings_list,
                                    decision="error",
                                    reason="error.failclosed",
                                    rule_id=None,
                                    policy_version=policy_ver,
                                    mode=mode,
                                    would_deny=False,
                                    start_time=t0,
                                    trust_tier=trust_tier,
                                    telemetry_state=state,
                                )
                                return _error_result("[mcpgw] error: error.failclosed")

                    if run_prov is not None:
                        run_labels_set = run_prov.labels
                        flow_res = check_flow(
                            arguments,
                            run_prov.fingerprints,
                            shingle_threshold=self._runs_cfg.shingle_threshold,
                        )
                        if (
                            not flow_res.flow_match
                            and self._runs_cfg.fragment_buffer_enabled
                            and bool(tags & _SINK_TAGS)
                            and run_ctx.run_id is not None
                        ):
                            recent_frags: list[str] = []
                            if hasattr(self.runs, "get_egress_fragments"):
                                with contextlib.suppress(Exception):
                                    recent_frags = await self.runs.get_egress_fragments(
                                        run_ctx.run_id,
                                        max_calls=self._runs_cfg.fragment_buffer_calls,
                                    )
                            else:
                                recent_frags = self._fragment_fallback.get_list(run_ctx.run_id)
                            frag_res = check_fragmented_flow(
                                recent_frags,
                                arguments,
                                run_prov.fingerprints,
                                shingle_threshold=self._runs_cfg.shingle_threshold,
                            )
                            if frag_res.flow_match:
                                flow_res = frag_res
                                findings_list.append("flow_fragment_buffer")
                        if flow_res.flow_match:
                            findings_list.append("flow_match")
                            self._telemetry.record_inspector_hit(
                                inspector="flow",
                                rule_id="flow_match",
                                severity="high",
                            )
                            for src in flow_res.decoded_sources:
                                findings_list.append(f"flow_decoded:{src}")
                    else:
                        flow_res = check_flow(
                            arguments,
                            FingerprintSet(),
                            shingle_threshold=self._runs_cfg.shingle_threshold,
                        )
                    self._telemetry.set_span_attributes(
                        insp_span,
                        {
                            "mcpgw.findings_count": len(arg_findings),
                            "mcpgw.flow_match": flow_res.flow_match,
                        },
                    )

                facts = DeepFacts(
                    run_labels=run_labels_set,
                    flow_match=flow_res.flow_match,
                    flow_overlap=flow_res.shingle_overlap,
                    argument_severity=max_severity(arg_findings),
                    definition_severity=def_sev,
                    binding=run_ctx.binding,
                )
                with self._telemetry.start_span(
                    "mcpgw.policy",
                    attributes={
                        "mcpgw.phase": "deep",
                        "mcpgw.server": alias,
                        "mcpgw.tool": original_tool,
                    },
                ) as deep_span:
                    try:
                        decision = evaluate_deep(self.policy, run_ctx, op, facts, mode=mode)
                    except Exception as exc:
                        logger.warning("Deep policy error for %s.%s: %s", alias, original_tool, exc)
                        self._telemetry.mark_error(deep_span, "policy_engine_unavailable")
                        findings_list.append("policy_engine_unavailable")
                        if mode == "enforce" and self._tier_is_closed(trust_tier):
                            state.error_origin = "policy"
                            await self._record_call(
                                run_ctx=run_ctx,
                                server=alias,
                                tool=original_tool,
                                args_hash=args_hash,
                                labels=sorted(run_labels_set) or None,
                                findings=findings_list,
                                decision="error",
                                reason="error.failclosed",
                                rule_id=None,
                                policy_version=policy_ver,
                                mode=mode,
                                would_deny=False,
                                start_time=t0,
                                trust_tier=trust_tier,
                                telemetry_state=state,
                            )
                            return _error_result("[mcpgw] error: error.failclosed")
                        decision = Decision(verdict="allow", reason="allow.failopen", rule_id=None)
                    else:
                        self._telemetry.set_span_attributes(
                            deep_span,
                            {
                                "mcpgw.decision": decision.verdict,
                                "mcpgw.reason": decision.reason,
                                "mcpgw.rule_id": decision.rule_id,
                            },
                        )

                if decision.verdict == "deny":
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        labels=sorted(run_labels_set) or None,
                        findings=findings_list or None,
                        decision="deny",
                        reason=decision.reason,
                        rule_id=decision.rule_id,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                        trust_tier=trust_tier,
                        telemetry_state=state,
                    )
                    return _error_result(_format_denial(decision))

                # Optional async semantic / LLM judge tier (off by default, KB-01 mitigation).
                if (
                    self._semantic_judge is not None
                    and bool(tags & _SINK_TAGS)
                    and not flow_res.flow_match
                    and run_ctx.run_id is not None
                    and (
                        "private" in run_labels_set
                        or bool(self._semantic_excerpts.get_list(run_ctx.run_id))
                    )
                ):
                    excerpts = self._semantic_excerpts.get_list(run_ctx.run_id)
                    if excerpts:
                        arg_flat = json.dumps(extract_leaf_fields(arguments), sort_keys=True)
                        try:
                            sem_res = await asyncio.wait_for(
                                self._semantic_judge.evaluate(
                                    run_id=run_ctx.run_id,
                                    server=alias,
                                    tool=original_tool,
                                    labeled_excerpts=excerpts,
                                    arguments_text=arg_flat,
                                ),
                                timeout=self._inspection_cfg.semantic_judge_timeout_s,
                            )
                        except Exception as sem_exc:
                            logger.warning(
                                "Semantic judge failed (deterministic core intact): %s", sem_exc
                            )
                            findings_list.append("semantic_judge:error")
                        else:
                            if sem_res.flagged:
                                findings_list.append(
                                    f"semantic_judge:{sem_res.model}:{sem_res.score}"
                                )
                                sem_act = self._inspection_cfg.semantic_judge_action
                                if mode == "audit" or sem_act == "audit":
                                    pin_would_deny = True
                                elif mode == "enforce" and sem_act == "deny":
                                    sem_dec = Decision(
                                        verdict="deny",
                                        reason="deny.semantic_judge",
                                        rule_id="semantic-judge",
                                    )
                                    await self._record_call(
                                        run_ctx=run_ctx,
                                        server=alias,
                                        tool=original_tool,
                                        args_hash=args_hash,
                                        labels=sorted(run_labels_set) or None,
                                        findings=findings_list,
                                        decision="deny",
                                        reason=sem_dec.reason,
                                        rule_id=sem_dec.rule_id,
                                        policy_version=policy_ver,
                                        mode=mode,
                                        would_deny=False,
                                        start_time=t0,
                                        trust_tier=trust_tier,
                                        telemetry_state=state,
                                    )
                                    return _error_result(_format_denial(sem_dec))
                                elif (
                                    mode == "enforce"
                                    and sem_act == "ask"
                                    and decision.verdict == "allow"
                                ):
                                    decision = Decision(
                                        verdict="ask",
                                        reason="ask.semantic_judge",
                                        rule_id="semantic-judge",
                                    )

            if decision.verdict == "ask":
                preview = redact_args_preview(arguments)
                apr_status, apr_rec = await self.approvals.check_or_create(
                    identity=run_ctx.identity,
                    run_id=run_ctx.run_id,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    args_preview=preview,
                    labels=sorted(run_labels_set) or None,
                    rule_id=decision.rule_id,
                    ttl_s=self._approvals_cfg.ttl_s,
                )
                if apr_status == "approved":
                    self._record_approval_wait(apr_rec, outcome="approved")
                    findings_list.append(f"approval_approved:{apr_rec.id}")
                    decision = Decision(
                        verdict="allow",
                        reason="allow.approval",
                        rule_id=decision.rule_id,
                    )
                elif apr_status == "denied":
                    self._record_approval_wait(apr_rec, outcome="denied")
                    findings_list.append(f"approval_denied:{apr_rec.id}")
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        labels=sorted(run_labels_set) or None,
                        findings=findings_list,
                        decision="deny",
                        reason="deny.approval_denied",
                        rule_id=decision.rule_id,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                        trust_tier=trust_tier,
                        telemetry_state=state,
                    )
                    return _error_result(f"[mcpgw] deny: deny.approval_denied (id={apr_rec.id})")
                else:
                    if apr_status == "pending_created":
                        self._approval_created_at[apr_rec.id] = time.perf_counter()
                        findings_list.append(f"approval_required:{apr_rec.id}")
                        if self._webhook is not None:
                            await self._webhook.notify(apr_rec)
                    else:
                        findings_list.append(f"approval_pending:{apr_rec.id}")
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        labels=sorted(run_labels_set) or None,
                        findings=findings_list,
                        decision="ask",
                        reason=decision.reason,
                        rule_id=decision.rule_id,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                        trust_tier=trust_tier,
                        telemetry_state=state,
                    )
                    return _error_result(_format_approval_prompt(decision, apr_rec))

            # Pre-flight evidence writability check for fail-closed tiers before mutating upstream.
            if self._tier_is_closed(trust_tier):
                try:
                    self.evidence.ping()
                except (sqlite3.Error, OSError) as exc:
                    logger.warning("EvidenceStore unavailable before call (%s): %s", alias, exc)
                    state.decision = "error"
                    state.reason = "error.failclosed"
                    state.error_origin = "evidence_store"
                    return _error_result("[mcpgw] error: error.failclosed")

        meta_dict: dict[str, Any] | None = dict(params.meta) if params.meta is not None else None
        rule_id = decision.rule_id if decision is not None else None
        would_deny = (decision.would_deny if decision is not None else False) or pin_would_deny
        is_idempotent = "idempotent" in tags

        upstream_t0 = time.perf_counter()
        with self._telemetry.start_span(
            "mcpgw.upstream",
            attributes={"mcpgw.server": alias, "mcpgw.tool": original_tool},
        ) as upstream_span:
            try:
                if mode == "off":
                    result = await upstream.call_tool(
                        original_tool,
                        arguments,
                        meta=meta_dict,
                        timeout=upstream.timeout_s,
                    )
                else:
                    result, resilience_notes = await self._call_upstream_resilient(
                        alias=alias,
                        upstream=upstream,
                        original_tool=original_tool,
                        arguments=arguments,
                        meta_dict=meta_dict,
                        is_idempotent=is_idempotent,
                    )
                    findings_list.extend(resilience_notes)
            except UpstreamTimeout as exc:
                state.upstream_ms = (time.perf_counter() - upstream_t0) * 1000.0
                state.error_origin = "upstream"
                self._telemetry.mark_error(upstream_span, "error.upstream_timeout")
                await self._record_call(
                    run_ctx=run_ctx,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    labels=sorted(run_labels_set) or None,
                    findings=findings_list or None,
                    decision="error",
                    reason="error.upstream_timeout",
                    rule_id=rule_id,
                    policy_version=policy_ver,
                    mode=mode,
                    would_deny=would_deny,
                    start_time=t0,
                    trust_tier=trust_tier,
                    telemetry_state=state,
                )
                return _error_result(f"[mcpgw] error: error.upstream_timeout ({exc.message})")
            except UpstreamUnavailable as exc:
                state.upstream_ms = (time.perf_counter() - upstream_t0) * 1000.0
                state.error_origin = "upstream"
                self._telemetry.mark_error(upstream_span, "error.upstream_unavailable")
                await self._record_call(
                    run_ctx=run_ctx,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    labels=sorted(run_labels_set) or None,
                    findings=findings_list or None,
                    decision="error",
                    reason="error.upstream_unavailable",
                    rule_id=rule_id,
                    policy_version=policy_ver,
                    mode=mode,
                    would_deny=would_deny,
                    start_time=t0,
                    trust_tier=trust_tier,
                    telemetry_state=state,
                )
                return _error_result(f"[mcpgw] error: error.upstream_unavailable ({exc.message})")
            except UpstreamError as exc:
                state.upstream_ms = (time.perf_counter() - upstream_t0) * 1000.0
                state.error_origin = "upstream"
                self._telemetry.mark_error(upstream_span, exc.code)
                await self._record_call(
                    run_ctx=run_ctx,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    labels=sorted(run_labels_set) or None,
                    findings=findings_list or None,
                    decision="error",
                    reason=exc.code,
                    rule_id=rule_id,
                    policy_version=policy_ver,
                    mode=mode,
                    would_deny=would_deny,
                    start_time=t0,
                    trust_tier=trust_tier,
                    telemetry_state=state,
                )
                return _error_result(f"[mcpgw] error: {exc.code} ({exc.message})")
            state.upstream_ms = (time.perf_counter() - upstream_t0) * 1000.0

        if mode != "off" and op is not None:
            effective_max_chars = (
                self.policy.max_result_chars
                if self.policy.max_result_chars is not None
                else self._inspection_cfg.max_result_chars or DEFAULT_MAX_RESULT_CHARS
            )
            with self._telemetry.start_span(
                "mcpgw.inspect",
                attributes={"mcpgw.phase": "result", "mcpgw.server": alias},
            ) as res_insp_span:
                result, res_insp = apply_result_inspection(
                    result,
                    max_result_chars=effective_max_chars,
                    on_injection=self._inspection_cfg.on_injection,
                    on_secret=self._inspection_cfg.on_secret,
                    on_oversize=self._inspection_cfg.on_oversize,
                )
                for rf in res_insp.findings:
                    findings_list.append(f"{rf.severity}:{rf.rule_id}")
                    self._telemetry.record_inspector_hit(
                        inspector="result",
                        rule_id=rf.rule_id,
                        severity=rf.severity,
                    )
                if res_insp.modified:
                    findings_list.append(f"result_action:{res_insp.action}")
                self._telemetry.set_span_attributes(
                    res_insp_span,
                    {"mcpgw.findings_count": len(res_insp.findings)},
                )

            added_labels = resolve_result_labels(
                self.policy,
                run_ctx,
                op,
                result_severity=res_insp.max_severity,
            )
            if added_labels and run_ctx.run_id is not None and not run_store_degraded:
                try:
                    fp = fingerprint_text(
                        res_insp.extracted_text,
                        max_fingerprints=self._runs_cfg.max_fingerprints,
                    )
                    await self.runs.record_labels(
                        run_ctx.run_id,
                        identity=run_ctx.identity,
                        binding=run_ctx.binding,
                        labels=added_labels,
                        source_server=alias,
                        source_tool=original_tool,
                        fingerprints=fp,
                    )
                    run_labels_set = run_labels_set | added_labels
                    if self._semantic_judge is not None and res_insp.extracted_text:
                        self._semantic_excerpts.append(
                            run_ctx.run_id, res_insp.extracted_text[:1024]
                        )
                except Exception as exc:
                    logger.warning("RunStore write error for run_id=%s: %s", run_ctx.run_id, exc)
                    findings_list.append("run_store_unavailable")

            if (
                self._runs_cfg.fragment_buffer_enabled
                and bool(tags & _SINK_TAGS)
                and run_ctx.run_id is not None
                and not run_store_degraded
            ):
                leaf_fields = extract_leaf_fields(arguments)
                if leaf_fields:
                    frag_json = json.dumps(leaf_fields, sort_keys=True, separators=(",", ":"))
                    if hasattr(self.runs, "record_egress_fragment"):
                        with contextlib.suppress(Exception):
                            await self.runs.record_egress_fragment(
                                run_ctx.run_id,
                                frag_json,
                                max_calls=self._runs_cfg.fragment_buffer_calls,
                                max_chars=self._runs_cfg.fragment_buffer_chars,
                            )
                    else:
                        self._fragment_fallback.append(
                            run_ctx.run_id,
                            frag_json[: self._runs_cfg.fragment_buffer_chars],
                            max_items=self._runs_cfg.fragment_buffer_calls,
                        )

        recorded = await self._record_call(
            run_ctx=run_ctx,
            server=alias,
            tool=original_tool,
            args_hash=args_hash,
            labels=sorted(run_labels_set) or None,
            findings=findings_list or None,
            decision="allow" if decision is not None else None,
            reason=decision.reason if decision is not None else None,
            rule_id=rule_id,
            policy_version=policy_ver,
            mode=mode,
            would_deny=would_deny,
            start_time=t0,
            trust_tier=trust_tier,
            telemetry_state=state,
        )
        if not recorded:
            return _error_result("[mcpgw] error: error.failclosed")
        return result

    async def _on_list_resources(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListResourcesResult:
        self._track_session(ctx)
        return types.ListResourcesResult(resources=[])

    async def _on_read_resource(
        self,
        ctx: ServerRequestContext[None],
        params: types.ReadResourceRequestParams,
    ) -> types.ReadResourceResult:
        self._track_session(ctx)
        run_ctx, _ = await self._resolve_context(ctx, params_meta=params.meta, increment_call=False)
        with contextlib.suppress(sqlite3.Error, OSError):
            await self.evidence.append(
                EvidenceInput(
                    kind="call",
                    request_id=run_ctx.request_id,
                    run_id=run_ctx.run_id,
                    binding=run_ctx.binding,
                    identity=run_ctx.identity,
                    tool=f"resources/read:{params.uri}",
                    decision="deny",
                    reason="deny.resources_disabled",
                    policy_version=self.policy.policy_version,
                    mode=self.config.mode,
                )
            )
        raise MCPError(types.INVALID_REQUEST, "[mcpgw] deny: deny.resources_disabled")

    async def _on_list_prompts(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListPromptsResult:
        self._track_session(ctx)
        return types.ListPromptsResult(prompts=[])

    async def _on_get_prompt(
        self,
        ctx: ServerRequestContext[None],
        params: types.GetPromptRequestParams,
    ) -> types.GetPromptResult:
        self._track_session(ctx)
        run_ctx, _ = await self._resolve_context(ctx, params_meta=params.meta, increment_call=False)
        with contextlib.suppress(sqlite3.Error, OSError):
            await self.evidence.append(
                EvidenceInput(
                    kind="call",
                    request_id=run_ctx.request_id,
                    run_id=run_ctx.run_id,
                    binding=run_ctx.binding,
                    identity=run_ctx.identity,
                    tool=f"prompts/get:{params.name}",
                    decision="deny",
                    reason="deny.prompts_disabled",
                    policy_version=self.policy.policy_version,
                    mode=self.config.mode,
                )
            )
        raise MCPError(types.INVALID_REQUEST, "[mcpgw] deny: deny.prompts_disabled")

    async def _handle_sighup_reload(self) -> None:
        try:
            ver = await self.reload_policy(actor="sighup")
            logger.info("Reloaded policy via SIGHUP (version=%s)", ver)
        except Exception as exc:
            logger.warning("SIGHUP policy reload failed (keeping active policy): %s", exc)

    async def _periodic_policy_watch_loop(self) -> None:
        interval = max(0.5, self.config.policy_reload_interval_s)
        while True:
            await asyncio.sleep(interval)
            if self._policy_path is None:
                continue
            try:
                cur_mtime = self._policy_path.stat().st_mtime_ns
                if self._policy_mtime_ns is None or cur_mtime != self._policy_mtime_ns:
                    await self.reload_policy(actor="hot_reload")
            except Exception as exc:
                logger.warning("Policy hot-reload failed (keeping active policy): %s", exc)

    async def _periodic_refresh_loop(self) -> None:
        interval = self.config.effective_refresh_interval_s
        while True:
            await asyncio.sleep(interval)
            try:
                await self.registry.refresh(notify_on_change=True)
            except Exception as exc:
                logger.warning("Periodic registry refresh failed: %s", exc)

    async def _periodic_health_loop(self) -> None:
        interval = self._resilience_cfg.health_check_interval_s
        while True:
            await asyncio.sleep(interval)
            try:
                await self.registry.poll_health()
            except Exception as exc:
                logger.warning("Periodic upstream health poll failed: %s", exc)

    async def _periodic_checkpoint_loop(self) -> None:
        interval = max(0.5, self._evidence_cfg.checkpoint_interval_s)
        while True:
            await asyncio.sleep(interval)
            await self._maybe_checkpoint(force=True)

    async def _periodic_langfuse_flush_loop(self) -> None:
        interval = max(0.2, self._obs_cfg.flush_interval_s)
        while True:
            await asyncio.sleep(interval)
            if self._langfuse is not None:
                with contextlib.suppress(Exception):
                    await self._langfuse.flush()

    @asynccontextmanager
    async def lifespan_context(self) -> AsyncIterator[GatewayServer]:
        """Start upstreams, run periodic refresh/health/checkpoint loops, and clean up on exit."""
        await self.registry.start_all()
        self._refresh_task = asyncio.create_task(
            self._periodic_refresh_loop(),
            name="mcpgw-registry-refresh",
        )
        self._health_task = asyncio.create_task(
            self._periodic_health_loop(),
            name="mcpgw-upstream-health",
        )
        if self._signing_key is not None and self._evidence_cfg.checkpoint_interval_s > 0:
            self._checkpoint_task = asyncio.create_task(
                self._periodic_checkpoint_loop(),
                name="mcpgw-evidence-checkpoint",
            )
        if self._langfuse is not None and self._obs_cfg.flush_interval_s > 0:
            self._langfuse_flush_task = asyncio.create_task(
                self._periodic_langfuse_flush_loop(),
                name="mcpgw-langfuse-flush",
            )
        if self.config.policy_hot_reload and self._policy_path is not None:
            self._policy_watch_task = asyncio.create_task(
                self._periodic_policy_watch_loop(),
                name="mcpgw-policy-watch",
            )
        if hasattr(signal, "SIGHUP"):
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop = asyncio.get_running_loop()
                loop.add_signal_handler(
                    signal.SIGHUP,
                    lambda: asyncio.create_task(self._handle_sighup_reload()),
                )
        try:
            yield self
        finally:
            if hasattr(signal, "SIGHUP"):
                with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                    asyncio.get_running_loop().remove_signal_handler(signal.SIGHUP)
            for task in (
                self._refresh_task,
                self._health_task,
                self._checkpoint_task,
                self._langfuse_flush_task,
                self._policy_watch_task,
            ):
                if task is not None:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
            self._refresh_task = None
            self._health_task = None
            self._checkpoint_task = None
            self._langfuse_flush_task = None
            self._policy_watch_task = None
            await self._maybe_checkpoint(force=True)
            if self._langfuse is not None:
                with contextlib.suppress(Exception):
                    if self._owns_langfuse:
                        await self._langfuse.close()
                    else:
                        await self._langfuse.flush()
            if self._owns_telemetry:
                self._telemetry.shutdown()
            else:
                self._telemetry.force_flush()
            self._fragment_fallback.clear()
            self._semantic_excerpts.clear()
            await self.registry.close_all()
            if self._owns_evidence:
                self.evidence.close()
            if self._owns_pins:
                self.pins.close()
            if self._owns_runs:
                self.runs.close()
            if self._owns_approvals:
                self.approvals.close()
            if self._owns_credentials:
                self.credentials.close()

    def build_http_app(self, *, host: str = "127.0.0.1") -> Any:
        """Build the Starlette Streamable HTTP app with control, admin, and Bearer auth."""
        app = self.server.streamable_http_app(
            streamable_http_path="/mcp",
            host=host,
            stateless_http=self.config.listen.stateless_http,
            json_response=self.config.listen.json_response,
        )
        app.routes[:0] = build_admin_routes(self)
        app.add_middleware(_BearerAuthMiddleware, gateway=self)
        return app

    async def serve_stdio(self) -> None:
        """Serve the gateway over stdio (protocol messages on stdout, logs on stderr)."""
        self._transport_mode = "stdio"
        async with self.lifespan_context():
            init_opts = self.server.create_initialization_options(
                NotificationOptions(tools_changed=True)
            )
            async with stdio_server() as (read_stream, write_stream):
                await self.server.run(read_stream, write_stream, init_opts)

    async def serve_http(self, *, host: str | None = None, port: int | None = None) -> None:
        """Serve the gateway over Streamable HTTP at /mcp."""
        self._transport_mode = "http"
        bind_host = host or self.config.listen.host
        bind_port = port if port is not None else self.config.listen.port
        async with self.lifespan_context():
            app = self.build_http_app(host=bind_host)
            uv_config = uvicorn.Config(app, host=bind_host, port=bind_port, log_level="warning")
            uv_server = uvicorn.Server(uv_config)
            await uv_server.serve()
