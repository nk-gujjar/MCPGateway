"""Read-only Admin REST API, `/healthz`, and `/control/run-tokens` routes."""

from __future__ import annotations

import contextlib
import secrets
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from mcpgw.admin.dashboard import render_admin_dashboard_html
from mcpgw.evidence.store import EvidenceInput
from mcpgw.identity.models import IdentityRecord
from mcpgw.identity.tokens import issue_run_token

if TYPE_CHECKING:
    from mcpgw.edge.gateway import GatewayServer


def _caller_identity(gateway: GatewayServer, request: Request) -> IdentityRecord | None:
    ident = request.scope.get("mcpgw_identity")
    if isinstance(ident, IdentityRecord):
        return ident
    if not gateway.requires_http_auth:
        return gateway.authenticator.resolve_stdio_identity()
    return None


def _is_admin_authorized(gateway: GatewayServer, ident: IdentityRecord | None) -> bool:
    if ident is None:
        return False
    if not gateway.requires_http_auth:
        return True
    ctrl = gateway._control_cfg
    allowed_ids = set(ctrl.admin_identities)
    allowed_groups = set(ctrl.admin_groups)
    if not allowed_ids and not allowed_groups:
        return True
    if ident.id in allowed_ids:
        return True
    return bool(ident.groups & allowed_groups)


def _health_snapshot(gateway: GatewayServer) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for cfg in gateway.config.servers:
        breaker = gateway.get_breaker(cfg.alias)
        in_catalog = any(
            al == cfg.alias for al, _ in gateway.registry.catalog.reverse_map.values()
        ) or (cfg.alias in gateway.registry.upstreams)
        items.append(
            {
                "alias": cfg.alias,
                "transport": cfg.transport,
                "trust_tier": cfg.trust_tier,
                "circuit_state": breaker.state,
                "recent_failures": len(breaker._failures),
                "registered": in_catalog,
            }
        )
    return items


def _decisions_snapshot(gateway: GatewayServer, limit: int = 50) -> list[dict[str, Any]]:
    rows = gateway.evidence.tail(limit=limit)
    out: list[dict[str, Any]] = []
    for row in reversed(rows):
        target = f"{row.server}.{row.tool}" if row.server and row.tool else (row.tool or row.server)
        out.append(
            {
                "seq": row.seq,
                "ts": row.ts,
                "kind": row.kind,
                "identity": row.identity,
                "target": target,
                "run_id": row.run_id,
                "binding": row.binding,
                "decision": row.decision,
                "reason": row.reason,
                "rule_id": row.rule_id,
                "would_deny": bool(row.would_deny),
                "latency_ms": row.latency_ms,
            }
        )
    return out


def _pins_snapshot(gateway: GatewayServer) -> list[dict[str, Any]]:
    return [
        {
            "server": p.server,
            "tool": p.tool,
            "exposed": f"{p.server}__{p.tool}",
            "status": p.status,
            "definition_hash": p.definition_hash,
            "last_finding_severity": p.last_finding_severity,
            "approved_by": p.approved_by,
            "approved_at": p.approved_at,
        }
        for p in gateway.pins.list_pins()
    ]


def _approvals_snapshot(gateway: GatewayServer) -> list[dict[str, Any]]:
    return [
        {
            "id": a.id,
            "run_id": a.run_id,
            "identity": a.identity,
            "server": a.server,
            "tool": a.tool,
            "exposed": f"{a.server}__{a.tool}",
            "status": a.status,
            "scope": a.scope,
            "rule_id": a.rule_id,
            "args_hash": a.args_hash,
            "expires_at": a.expires_at,
            "decided_by": a.decided_by,
        }
        for a in gateway.approvals.list_approvals()
    ]


def build_admin_routes(gateway: GatewayServer) -> list[Route]:
    """Create Starlette routes for `/healthz`, `/control/run-tokens`, and `/admin/*`."""

    async def healthz(request: Request) -> JSONResponse:
        servers = _health_snapshot(gateway)
        any_open = any(s["circuit_state"] == "open" for s in servers)
        return JSONResponse(
            {
                "status": "degraded" if any_open else "ok",
                "version": "1.0.0",
                "mode": gateway.config.mode,
                "servers": servers,
            }
        )

    async def issue_control_run_token(request: Request) -> JSONResponse:
        ident = _caller_identity(gateway, request)
        if ident is None:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                body = {}
        except Exception:
            body = {}
        requested_run_id = body.get("run_id")
        if requested_run_id is not None and not isinstance(requested_run_id, str):
            return JSONResponse({"error": "run_id must be a string"}, status_code=400)
        ttl_raw = body.get("ttl_s")
        ttl_s = (
            float(ttl_raw)
            if isinstance(ttl_raw, int | float) and not isinstance(ttl_raw, bool) and ttl_raw > 0
            else gateway._control_cfg.run_token_ttl_s
        )
        token, claims = issue_run_token(
            gateway._run_token_secret,
            identity=ident.id,
            run_id=requested_run_id,
            ttl_s=min(ttl_s, 86_400.0),
        )
        with contextlib.suppress(Exception):
            await gateway.evidence.append(
                EvidenceInput(
                    kind="admin",
                    run_id=claims.run_id,
                    binding="strong",
                    identity=ident.id,
                    decision="allow",
                    reason="control.run_token_issued",
                    policy_version=gateway.policy.policy_version,
                    mode=gateway.config.mode,
                )
            )
        return JSONResponse(
            {
                "run_token": token,
                "run_id": claims.run_id,
                "identity": claims.identity,
                "binding": "strong",
                "expires_at": claims.exp,
            }
        )

    def _require_admin(request: Request) -> JSONResponse | None:
        if not gateway._control_cfg.admin_enabled:
            return JSONResponse({"error": "Admin API disabled"}, status_code=404)
        ident = _caller_identity(gateway, request)
        if ident is None:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        if not _is_admin_authorized(gateway, ident):
            return JSONResponse({"error": "Forbidden"}, status_code=403)
        return None

    async def admin_overview(request: Request) -> JSONResponse:
        denied = _require_admin(request)
        if denied is not None:
            return denied
        health = _health_snapshot(gateway)
        pins = _pins_snapshot(gateway)
        approvals = _approvals_snapshot(gateway)
        decisions = _decisions_snapshot(gateway, limit=50)
        return JSONResponse(
            {
                "version": "1.0.0",
                "mode": gateway.config.mode,
                "health": health,
                "pins": pins,
                "approvals": approvals,
                "decisions": decisions,
                "quarantined_count": sum(1 for p in pins if p["status"] == "quarantined"),
                "pending_approvals_count": sum(1 for a in approvals if a["status"] == "pending"),
            }
        )

    async def admin_decisions(request: Request) -> JSONResponse:
        denied = _require_admin(request)
        if denied is not None:
            return denied
        raw_lim = request.query_params.get("limit", "50")
        try:
            limit = max(1, min(500, int(raw_lim)))
        except ValueError:
            limit = 50
        return JSONResponse({"decisions": _decisions_snapshot(gateway, limit=limit)})

    async def admin_pins(request: Request) -> JSONResponse:
        denied = _require_admin(request)
        if denied is not None:
            return denied
        return JSONResponse({"pins": _pins_snapshot(gateway)})

    async def admin_approvals(request: Request) -> JSONResponse:
        denied = _require_admin(request)
        if denied is not None:
            return denied
        return JSONResponse({"approvals": _approvals_snapshot(gateway)})

    async def admin_health(request: Request) -> JSONResponse:
        denied = _require_admin(request)
        if denied is not None:
            return denied
        return JSONResponse({"servers": _health_snapshot(gateway)})

    async def admin_ui(request: Request) -> HTMLResponse:
        if not gateway._control_cfg.admin_enabled:
            return HTMLResponse("Admin UI disabled", status_code=404)
        nonce = secrets.token_urlsafe(16)
        html = render_admin_dashboard_html(nonce=nonce)
        csp = (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        return HTMLResponse(
            html,
            headers={
                "Content-Security-Policy": csp,
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
            },
        )

    return [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/control/run-tokens", issue_control_run_token, methods=["POST"]),
        Route("/admin/", admin_ui, methods=["GET"]),
        Route("/admin", admin_ui, methods=["GET"]),
        Route("/admin/api/overview", admin_overview, methods=["GET"]),
        Route("/admin/api/decisions", admin_decisions, methods=["GET"]),
        Route("/admin/api/pins", admin_pins, methods=["GET"]),
        Route("/admin/api/approvals", admin_approvals, methods=["GET"]),
        Route("/admin/api/health", admin_health, methods=["GET"]),
    ]
