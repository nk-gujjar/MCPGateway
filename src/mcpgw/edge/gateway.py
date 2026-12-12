"""Gateway MCP server aggregating upstreams with identity, policy, and evidence."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, cast

import uvicorn
from mcp import types
from mcp.server import NotificationOptions, Server
from mcp.server.context import ServerRequestContext
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server
from starlette.types import ASGIApp, Receive, Scope, Send

from mcpgw.edge.errors import UpstreamError, UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.upstream import create_upstream
from mcpgw.evidence.canonical import hash_arguments
from mcpgw.evidence.store import EvidenceInput, EvidenceStore
from mcpgw.identity.auth import Authenticator, build_run_context
from mcpgw.identity.models import IdentityRecord, RunContext
from mcpgw.inspect.definition import inspect_definition, max_severity
from mcpgw.inspect.models import Severity
from mcpgw.pins.store import PinStore
from mcpgw.policy.engine import (
    consume_limits,
    evaluate_fast,
    evaluate_registration_quarantine,
    resolve_tags,
)
from mcpgw.policy.loader import load_policy
from mcpgw.policy.models import Counters, Decision, Operation, Policy
from mcpgw.registry.config import GatewayConfig, ServerConfig
from mcpgw.registry.registry import UpstreamRegistry

logger = logging.getLogger("mcpgw.gateway")


def _error_result(text: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        is_error=True,
    )


def _format_denial(decision: Decision) -> str:
    if decision.rule_id:
        return f"[mcpgw] {decision.verdict}: {decision.reason} (rule {decision.rule_id})"
    return f"[mcpgw] {decision.verdict}: {decision.reason}"


class _BearerAuthMiddleware:
    """Pure ASGI middleware enforcing Bearer API key auth on HTTP /mcp requests."""

    def __init__(self, app: ASGIApp, gateway: GatewayServer) -> None:
        self.app = app
        self.gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self.gateway.requires_http_auth:
            await self.app(scope, receive, send)
            return

        auth_header: str | None = None
        for name_bytes, value_bytes in scope.get("headers", ()):
            if name_bytes.lower() == b"authorization":
                auth_header = value_bytes.decode("latin-1")
                break

        identity = self.gateway.authenticator.authenticate_bearer(auth_header)
        if identity is None:
            await self.gateway.record_auth_failure()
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


class GatewayServer:
    """Aggregating MCP gateway server with identity, policy, and evidence."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        policy: Policy | None = None,
        evidence: EvidenceStore | None = None,
        pins: PinStore | None = None,
        config_dir: Path | None = None,
        cwd: Path | None = None,
    ) -> None:
        self.config = config
        self._connections: weakref.WeakSet[Any] = weakref.WeakSet()
        self._server_configs: dict[str, ServerConfig] = {s.alias: s for s in config.servers}
        self.authenticator = Authenticator(config.identities)
        self._counters = Counters()
        self._transport_mode: Literal["stdio", "http"] = "stdio"

        if policy is not None:
            self.policy = policy
        elif config.policy_file:
            self.policy = load_policy(_resolve_policy_path(config.policy_file, config_dir))
        else:
            self.policy = Policy(version=1, policy_version="0" * 12, default_decision="deny")

        resolved_storage = _resolve_storage_path(config.storage.url, config_dir)
        self._owns_evidence = evidence is None
        self.evidence = evidence if evidence is not None else EvidenceStore(resolved_storage)
        self._owns_pins = pins is None
        self.pins = pins if pins is not None else PinStore(resolved_storage)

        upstreams = {
            server_cfg.alias: create_upstream(server_cfg, cwd=cwd) for server_cfg in config.servers
        }
        self.registry = UpstreamRegistry(
            upstreams,
            on_catalog_changed=self._broadcast_tools_changed,
            on_tools_observed=self._reconcile_pins,
        )
        self.server: Server[None] = Server(
            "mcpgw",
            version="0.3.0",
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
            on_list_resources=self._on_list_resources,
            on_list_prompts=self._on_list_prompts,
        )
        self._refresh_task: asyncio.Task[None] | None = None

    @property
    def requires_http_auth(self) -> bool:
        """Return True when HTTP requests require Bearer API key authentication."""
        return self.authenticator.has_api_keys or self.config.mode != "off"

    async def record_auth_failure(self) -> None:
        """Append an anonymous deny.auth evidence record without logging any secrets."""
        await self.evidence.append(
            EvidenceInput(
                kind="call",
                identity="anonymous",
                decision="deny",
                reason="deny.auth",
                policy_version=None if self.config.mode == "off" else self.policy.policy_version,
                mode=self.config.mode,
            )
        )

    def _track_session(self, ctx: ServerRequestContext[None]) -> None:
        conn = getattr(ctx.session, "_connection", None)
        if conn is not None:
            self._connections.add(conn)

    def _resolve_context(self, ctx: ServerRequestContext[None]) -> RunContext:
        identity: IdentityRecord
        if ctx.request is not None and hasattr(ctx.request, "scope"):
            scope_ident = ctx.request.scope.get("mcpgw_identity")
            if isinstance(scope_ident, IdentityRecord):
                identity = scope_ident
            elif self.requires_http_auth:
                identity = IdentityRecord(id="anonymous", groups=frozenset(), auth_type="api_key")
            else:
                identity = self.authenticator.resolve_stdio_identity()
        else:
            identity = self.authenticator.resolve_stdio_identity()

        req_id = str(ctx.request_id) if ctx.request_id is not None else None
        return build_run_context(identity, request_id=req_id)

    async def _broadcast_tools_changed(self) -> None:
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

        run_ctx = self._resolve_context(ctx)
        visible: list[types.Tool] = []
        for tool in all_tools:
            resolved = self.registry.resolve(tool.name)
            if resolved is None:
                continue
            alias, original_tool = resolved
            pin = self.pins.get_pin(alias, original_tool)
            if self.config.mode == "enforce" and pin is not None and pin.status != "pinned":
                continue

            server_cfg = self._server_configs.get(alias)
            trust_tier = server_cfg.trust_tier if server_cfg is not None else "medium"
            tags = resolve_tags(self.policy, alias, original_tool)
            def_sev = cast(Severity | None, pin.last_finding_severity if pin else None)
            op = Operation(
                method="tools/list",
                server=alias,
                tool=original_tool,
                tags=tags,
                trust_tier=trust_tier,
                definition_severity=def_sev,
            )
            decision = evaluate_fast(
                self.policy,
                run_ctx,
                op,
                mode=self.config.mode,
            )
            if decision.verdict == "allow":
                visible.append(tool)
        return types.ListToolsResult(tools=visible)

    async def _record_call(
        self,
        *,
        run_ctx: RunContext,
        server: str | None,
        tool: str | None,
        args_hash: str,
        findings: list[str] | None,
        decision: str | None,
        reason: str | None,
        rule_id: str | None,
        policy_version: str | None,
        mode: str,
        would_deny: bool,
        start_time: float,
    ) -> None:
        latency_ms = (time.perf_counter() - start_time) * 1000.0
        await self.evidence.append(
            EvidenceInput(
                kind="call",
                request_id=run_ctx.request_id,
                run_id=run_ctx.run_id,
                binding=run_ctx.binding,
                identity=run_ctx.identity,
                server=server,
                tool=tool,
                args_hash=args_hash,
                findings=findings,
                decision=decision,
                reason=reason,
                rule_id=rule_id,
                policy_version=policy_version,
                mode=mode,
                would_deny=would_deny,
                latency_ms=latency_ms,
            )
        )

    async def _on_call_tool(
        self,
        ctx: ServerRequestContext[None],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        t0 = time.perf_counter()
        self._track_session(ctx)
        run_ctx = self._resolve_context(ctx)
        arguments = dict(params.arguments or {})
        args_hash = hash_arguments(arguments)
        mode = self.config.mode
        policy_ver = None if mode == "off" else self.policy.policy_version

        resolved = self.registry.resolve(params.name)
        if resolved is None:
            await self._record_call(
                run_ctx=run_ctx,
                server=None,
                tool=params.name,
                args_hash=args_hash,
                findings=None,
                decision="deny",
                reason="deny.unknown_tool",
                rule_id=None,
                policy_version=policy_ver,
                mode=mode,
                would_deny=False,
                start_time=t0,
            )
            return _error_result("[mcpgw] deny: deny.unknown_tool")

        alias, original_tool = resolved
        upstream = self.registry.upstreams.get(alias)
        if upstream is None:
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                findings=None,
                decision="error",
                reason="error.upstream_unavailable",
                rule_id=None,
                policy_version=policy_ver,
                mode=mode,
                would_deny=False,
                start_time=t0,
            )
            return _error_result("[mcpgw] error: error.upstream_unavailable")

        decision: Decision | None = None
        pin_would_deny = False
        if mode != "off":
            pin = self.pins.get_pin(alias, original_tool)
            if pin is not None and pin.status != "pinned":
                if mode == "enforce":
                    await self._record_call(
                        run_ctx=run_ctx,
                        server=alias,
                        tool=original_tool,
                        args_hash=args_hash,
                        findings=[f"pin_status:{pin.status}"],
                        decision="deny",
                        reason="deny.pin_mismatch",
                        rule_id=None,
                        policy_version=policy_ver,
                        mode=mode,
                        would_deny=False,
                        start_time=t0,
                    )
                    return _error_result("[mcpgw] deny: deny.pin_mismatch")
                pin_would_deny = True

            server_cfg = self._server_configs.get(alias)
            trust_tier = server_cfg.trust_tier if server_cfg is not None else "medium"
            tags = resolve_tags(self.policy, alias, original_tool)
            def_sev = cast(Severity | None, pin.last_finding_severity if pin else None)
            op = Operation(
                method="tools/call",
                server=alias,
                tool=original_tool,
                tags=tags,
                trust_tier=trust_tier,
                definition_severity=def_sev,
            )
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
            if decision.verdict != "allow":
                findings = ["ask_not_implemented"] if decision.ask_not_implemented else None
                await self._record_call(
                    run_ctx=run_ctx,
                    server=alias,
                    tool=original_tool,
                    args_hash=args_hash,
                    findings=findings,
                    decision="deny",
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    policy_version=policy_ver,
                    mode=mode,
                    would_deny=False,
                    start_time=t0,
                )
                return _error_result(_format_denial(decision))

        meta_dict: dict[str, Any] | None = dict(params.meta) if params.meta is not None else None
        findings = (
            ["ask_not_implemented"]
            if decision is not None and decision.ask_not_implemented
            else None
        )
        rule_id = decision.rule_id if decision is not None else None
        would_deny = (decision.would_deny if decision is not None else False) or pin_would_deny
        try:
            result = await upstream.call_tool(
                original_tool,
                arguments,
                meta=meta_dict,
                timeout=upstream.timeout_s,
            )
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                findings=findings,
                decision="allow" if decision is not None else None,
                reason=decision.reason if decision is not None else None,
                rule_id=rule_id,
                policy_version=policy_ver,
                mode=mode,
                would_deny=would_deny,
                start_time=t0,
            )
            return result
        except UpstreamTimeout as exc:
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                findings=findings,
                decision="error",
                reason="error.upstream_timeout",
                rule_id=rule_id,
                policy_version=policy_ver,
                mode=mode,
                would_deny=would_deny,
                start_time=t0,
            )
            return _error_result(f"[mcpgw] error: error.upstream_timeout ({exc.message})")
        except UpstreamUnavailable as exc:
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                findings=findings,
                decision="error",
                reason="error.upstream_unavailable",
                rule_id=rule_id,
                policy_version=policy_ver,
                mode=mode,
                would_deny=would_deny,
                start_time=t0,
            )
            return _error_result(f"[mcpgw] error: error.upstream_unavailable ({exc.message})")
        except UpstreamError as exc:
            await self._record_call(
                run_ctx=run_ctx,
                server=alias,
                tool=original_tool,
                args_hash=args_hash,
                findings=findings,
                decision="error",
                reason=exc.code,
                rule_id=rule_id,
                policy_version=policy_ver,
                mode=mode,
                would_deny=would_deny,
                start_time=t0,
            )
            return _error_result(f"[mcpgw] error: {exc.code} ({exc.message})")

    async def _on_list_resources(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListResourcesResult:
        self._track_session(ctx)
        return types.ListResourcesResult(resources=[])

    async def _on_list_prompts(
        self,
        ctx: ServerRequestContext[None],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListPromptsResult:
        self._track_session(ctx)
        return types.ListPromptsResult(prompts=[])

    async def _periodic_refresh_loop(self) -> None:
        interval = self.config.effective_refresh_interval_s
        while True:
            await asyncio.sleep(interval)
            try:
                await self.registry.refresh(notify_on_change=True)
            except Exception as exc:
                logger.warning("Periodic registry refresh failed: %s", exc)

    @asynccontextmanager
    async def lifespan_context(self) -> AsyncIterator[GatewayServer]:
        """Start upstreams, run periodic refresh loop, and clean up on exit."""
        await self.registry.start_all()
        self._refresh_task = asyncio.create_task(
            self._periodic_refresh_loop(),
            name="mcpgw-registry-refresh",
        )
        try:
            yield self
        finally:
            if self._refresh_task is not None:
                self._refresh_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._refresh_task
                self._refresh_task = None
            await self.registry.close_all()
            if self._owns_evidence:
                self.evidence.close()
            if self._owns_pins:
                self.pins.close()

    def build_http_app(self, *, host: str = "127.0.0.1") -> Any:
        """Build the Starlette Streamable HTTP app with Bearer auth middleware."""
        app = self.server.streamable_http_app(streamable_http_path="/mcp", host=host)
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
