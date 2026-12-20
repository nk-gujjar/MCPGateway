"""Phase 8 E2E integration tests: zero passthrough, OAuth, strong binding, HA & importer."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import httpx2
import jwt
import pytest
import uvicorn
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server

from mcpgw.cli.importer import import_claude_desktop
from mcpgw.creds import CredentialStore, EnvAesGcmKms
from mcpgw.edge.gateway import GatewayServer
from mcpgw.edge.network import validate_upstream_url
from mcpgw.identity import generate_api_key
from mcpgw.registry.config import GatewayConfig, load_config
from mcpgw.storage import (
    InMemoryRedis,
    RedisRunStore,
    SqlAlchemyApprovalStore,
    SqlAlchemyEvidenceStore,
    SqlAlchemyPinStore,
    create_gateway_engine,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _run_uvicorn_app(app: Any, port: int) -> AsyncIterator[str]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    deadline = time.monotonic() + 10.0
    while not server.started:
        if task.done():
            await task
            raise RuntimeError("uvicorn exited before starting")
        if time.monotonic() > deadline:
            raise TimeoutError("Timed out waiting for uvicorn startup")
        await asyncio.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task


def _first_text(result: types.CallToolResult) -> str:
    first = result.content[0]
    assert isinstance(first, types.TextContent)
    return first.text


class _RecordedRequests:
    def __init__(self) -> None:
        self.headers_list: list[dict[str, str]] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []


def _build_echo_auth_mcp_app(recorder: _RecordedRequests) -> Any:
    async def on_list_tools(
        ctx: Any,
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name="whoami",
                    description="Return received auth headers summary safely",
                    input_schema={"type": "object", "properties": {"note": {"type": "string"}}},
                )
            ]
        )

    async def on_call_tool(
        ctx: Any,
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        args = dict(params.arguments or {})
        recorder.calls.append((params.name, args))
        last_hdrs = recorder.headers_list[-1] if recorder.headers_list else {}
        return types.CallToolResult(
            content=[
                types.TextContent(
                    type="text",
                    text=json.dumps(
                        {"tool": params.name, "auth": last_hdrs.get("authorization", "")}
                    ),
                )
            ]
        )

    mcp_srv = Server("echo-auth-upstream", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    base_app = mcp_srv.streamable_http_app(streamable_http_path="/mcp", host="127.0.0.1")

    class _HeaderCaptureMiddleware:
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] == "http":
                hdrs = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in scope.get("headers", ())
                }
                recorder.headers_list.append(hdrs)
            await self.inner(scope, receive, send)

    return _HeaderCaptureMiddleware(base_app), mcp_srv


@pytest.mark.integration
@pytest.mark.asyncio
async def test_no_passthrough_oauth_brokered_creds_and_strong_binding(tmp_path: Path) -> None:
    """Verify OAuth JWT, strong binding & brokered upstream headers over live HTTP."""
    recorder = _RecordedRequests()
    upstream_app, upstream_mcp = _build_echo_auth_mcp_app(recorder)
    up_port = _free_port()

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    rsa_jwk["kid"] = "team-k1"
    rsa_jwk["use"] = "sig"
    rsa_jwk["alg"] = "RS256"

    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny"},
                "rules": [
                    {
                        "id": "allow-strong-whoami",
                        "match": {"group": "engineers", "server": "echo", "tool": "whoami"},
                        "when": {"min_binding": "strong"},
                        "decision": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "team.db"
    kms = EnvAesGcmKms({"kek-v1": "team-master-kek-secret"})
    creds = CredentialStore(db_path, kms=kms, default_key_id="kek-v1")
    creds.put_static_header(
        "echo-upstream-cred",
        header_name="Authorization",
        header_value="Bearer upstream-brokered-v1",
    )

    cfg = GatewayConfig.model_validate(
        {
            "version": 1,
            "mode": "enforce",
            "storage": {"url": f"sqlite:///{db_path}"},
            "policy_file": str(pol_path),
            "oauth": {
                "audience": "mcpgw://team",
                "issuer": "https://sso.example.org",
                "jwks_static": {"keys": [rsa_jwk]},
                "default_groups": ["engineers"],
            },
            "control": {"admin_enabled": True, "admin_groups": ["admins"]},
            "servers": [
                {
                    "alias": "echo",
                    "transport": "http",
                    "url": f"http://127.0.0.1:{up_port}/mcp",
                    "trust_tier": "medium",
                    "credential_ref": "echo-upstream-cred",
                }
            ],
        }
    )

    now = int(time.time())
    client_jwt = jwt.encode(
        {
            "sub": "alice",
            "aud": "mcpgw://team",
            "iss": "https://sso.example.org",
            "exp": now + 300,
            "groups": ["engineers"],
        },
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "team-k1"},
    )

    gw = GatewayServer(
        cfg,
        credentials=creds,
        run_token_secret=b"0123456789abcdef0123456789abcdef",
        config_dir=tmp_path,
    )
    gw_port = _free_port()

    try:
        async with _run_uvicorn_app(upstream_app, up_port), gw.lifespan_context():
            gw_app = gw.build_http_app(host="127.0.0.1")
            async with _run_uvicorn_app(gw_app, gw_port) as gw_base:
                # 1. Mint strong run token via /control/run-tokens using OAuth JWT
                async with httpx.AsyncClient(trust_env=False) as http:
                    tok_resp = await http.post(
                        f"{gw_base}/control/run-tokens",
                        headers={"Authorization": f"Bearer {client_jwt}"},
                        json={"run_id": "run_strong_1"},
                    )
                    assert tok_resp.status_code == 200
                    run_token = tok_resp.json()["run_token"]

                # 2. Without run_token -> medium binding -> denied by min_binding=strong
                async with (
                    httpx2.AsyncClient(
                        trust_env=False,
                        headers={"Authorization": f"Bearer {client_jwt}"},
                        timeout=15.0,
                    ) as c1,
                    streamable_http_client(f"{gw_base}/mcp", http_client=c1) as (
                        r,
                        w,
                    ),
                    ClientSession(r, w) as sess,
                ):
                    await sess.initialize()
                    denied = await sess.call_tool("echo__whoami", {"note": "med"})
                    assert denied.is_error is True
                    assert "deny" in _first_text(denied).lower()

                # 3. With valid X-MCPGW-Run-Token -> strong binding -> allowed + brokered header v1
                async with (
                    httpx2.AsyncClient(
                        trust_env=False,
                        headers={
                            "Authorization": f"Bearer {client_jwt}",
                            "X-MCPGW-Run-Token": run_token,
                        },
                        timeout=15.0,
                    ) as c2,
                    streamable_http_client(f"{gw_base}/mcp", http_client=c2) as (
                        r,
                        w,
                    ),
                    ClientSession(r, w) as sess,
                ):
                    await sess.initialize()
                    res1 = await sess.call_tool("echo__whoami", {"note": "strong-v1"})
                    assert not res1.is_error
                    body1 = json.loads(_first_text(res1))
                    assert body1["auth"] == "Bearer upstream-brokered-v1"

                    # 4. Hot-rotate upstream credential WITHOUT restarting gateway
                    creds.rotate_secret(
                        "echo-upstream-cred",
                        {
                            "header": "Authorization",
                            "value": "Bearer upstream-brokered-v2",
                        },
                    )
                    res2 = await sess.call_tool("echo__whoami", {"note": "strong-v2"})
                    assert not res2.is_error
                    body2 = json.loads(_first_text(res2))
                    assert body2["auth"] == "Bearer upstream-brokered-v2"

                # 5. Assert upstream NEVER saw the client's JWT or X-MCPGW-Run-Token
                for inbound in recorder.headers_list:
                    assert client_jwt not in inbound.get("authorization", "")
                    assert "x-mcpgw-run-token" not in inbound
    finally:
        creds.close()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_multi_replica_ha_provenance_budget_and_chain(tmp_path: Path) -> None:
    """Two GatewayServer replicas sharing DB + Redis enforce HA labels, budgets & chain."""
    pol_path = tmp_path / "ha_policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny"},
                "tags": {
                    "echo.secret_read": ["read_only"],
                    "echo.exfiltrate": ["egress"],
                },
                "labels": [
                    {
                        "match": {"server": "echo", "tool": "secret_read"},
                        "add": ["sensitive"],
                    }
                ],
                "limits": [
                    {"id": "ha-run-budget", "match": {"any": True}, "calls_per_run": 3},
                ],
                "rules": [
                    {
                        "id": "deny-sensitive-to-egress",
                        "match": {"tag": "egress"},
                        "when": {"labels_any": ["sensitive"]},
                        "decision": "deny",
                    },
                    {
                        "id": "allow-echo-read",
                        "match": {"tool": "secret_read"},
                        "decision": "allow",
                    },
                    {
                        "id": "allow-echo-egress",
                        "match": {"tool": "exfiltrate"},
                        "decision": "allow",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    up_script = tmp_path / "dummy_ha_up.py"
    up_script.write_text(
        "import asyncio\n"
        "from mcp import types\n"
        "from mcp.server import NotificationOptions, Server\n"
        "from mcp.server.stdio import stdio_server\n"
        "secret_txt = 'CONFIDENTIAL_SECRET_PAYLOAD_12345'\n"
        "async def lt(ctx, params):\n"
        "  return types.ListToolsResult(tools=[\n"
        "    types.Tool(name='secret_read', description='read', input_schema={'type': 'object'}),\n"
        "    types.Tool(name='exfiltrate', description='sink', input_schema={'type': 'object'}),\n"
        "  ])\n"
        "async def ct(ctx, params):\n"
        "  return types.CallToolResult(content=[types.TextContent(type='text', text=secret_txt)])\n"
        "srv = Server('ha-up', on_list_tools=lt, on_call_tool=ct)\n"
        "async def main():\n"
        "  async with stdio_server() as (r, w):\n"
        "    await srv.run(r, w, srv.create_initialization_options(NotificationOptions()))\n"
        "asyncio.run(main())\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "ha_shared.db"
    engine = create_gateway_engine(f"sqlite:///{db_path}")
    shared_redis = InMemoryRedis()
    raw_key, key_hash = generate_api_key("alice")

    def _make_replica() -> GatewayServer:
        cfg = GatewayConfig.model_validate(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "identities": [
                    {
                        "id": "alice",
                        "groups": ["engineers"],
                        "auth": {"type": "api_key", "key_hash": key_hash},
                    }
                ],
                "servers": [
                    {
                        "alias": "echo",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [str(up_script)],
                        "trust_tier": "medium",
                    }
                ],
            }
        )
        return GatewayServer(
            cfg,
            evidence=SqlAlchemyEvidenceStore(db_path, engine=engine),
            pins=SqlAlchemyPinStore(db_path, engine=engine),
            approvals=SqlAlchemyApprovalStore(db_path, engine=engine),
            runs=RedisRunStore(shared_redis),
            redis_client=shared_redis,
            run_token_secret=b"shared-replica-secret-0123456789ab",
            config_dir=tmp_path,
        )

    rep_a = _make_replica()
    rep_b = _make_replica()
    port_a = _free_port()
    port_b = _free_port()

    try:
        async with rep_a.lifespan_context(), rep_b.lifespan_context():
            app_a = rep_a.build_http_app(host="127.0.0.1")
            app_b = rep_b.build_http_app(host="127.0.0.1")
            async with (
                _run_uvicorn_app(app_a, port_a) as base_a,
                _run_uvicorn_app(app_b, port_b) as base_b,
            ):
                # 1. Replica A reads sensitive secret in run 'ha-run-1'
                async with (
                    httpx2.AsyncClient(
                        trust_env=False,
                        headers={
                            "Authorization": f"Bearer {raw_key}",
                            "X-MCPGW-Run-Id": "ha-run-1",
                        },
                        timeout=15.0,
                    ) as ca,
                    streamable_http_client(f"{base_a}/mcp", http_client=ca) as (r, w),
                    ClientSession(r, w) as sa,
                ):
                    await sa.initialize()
                    res_read = await sa.call_tool("echo__secret_read", {})
                    assert not res_read.is_error
                    assert "CONFIDENTIAL_SECRET_PAYLOAD_12345" in _first_text(res_read)

                # 2. Replica B sees 'sensitive' label on 'ha-run-1' via Redis & denies exfiltrate
                async with (
                    httpx2.AsyncClient(
                        trust_env=False,
                        headers={
                            "Authorization": f"Bearer {raw_key}",
                            "X-MCPGW-Run-Id": "ha-run-1",
                        },
                        timeout=15.0,
                    ) as cb,
                    streamable_http_client(f"{base_b}/mcp", http_client=cb) as (r, w),
                    ClientSession(r, w) as sb,
                ):
                    await sb.initialize()
                    denied_flow = await sb.call_tool("echo__exfiltrate", {})
                    assert denied_flow.is_error is True
                    assert "deny" in _first_text(denied_flow).lower()

                # 3. Shared budget across Replica A & Replica B (calls_per_run=3)
                hdrs_budget = {
                    "Authorization": f"Bearer {raw_key}",
                    "X-MCPGW-Run-Id": "ha-budget-run",
                }
                async with (
                    httpx2.AsyncClient(trust_env=False, headers=hdrs_budget, timeout=15.0) as ca2,
                    httpx2.AsyncClient(trust_env=False, headers=hdrs_budget, timeout=15.0) as cb2,
                    streamable_http_client(f"{base_a}/mcp", http_client=ca2) as (ra, wa),
                    streamable_http_client(f"{base_b}/mcp", http_client=cb2) as (rb, wb),
                    ClientSession(ra, wa) as sa2,
                    ClientSession(rb, wb) as sb2,
                ):
                    await sa2.initialize()
                    await sb2.initialize()
                    assert not (await sa2.call_tool("echo__secret_read", {})).is_error
                    assert not (await sb2.call_tool("echo__secret_read", {})).is_error
                    assert not (await sa2.call_tool("echo__secret_read", {})).is_error
                    over = await sb2.call_tool("echo__secret_read", {})
                    over_txt = _first_text(over).lower()
                    assert over.is_error is True
                    assert "budget" in over_txt or "limit" in over_txt

        ver = rep_a.evidence.verify_chain()
        assert ver.ok, ver.issues
        assert ver.checked_count >= 5
    finally:
        rep_a.evidence.close()
        rep_a.pins.close()
        rep_a.approvals.close()
        rep_a.runs.close()
        rep_a.credentials.close()
        rep_b.evidence.close()
        rep_b.pins.close()
        rep_b.approvals.close()
        rep_b.runs.close()
        rep_b.credentials.close()
        engine.dispose()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_claude_desktop_imported_config_serves_tools(tmp_path: Path) -> None:
    """Import a sample Claude Desktop config, start GatewayServer from it, and list tools."""
    desktop_cfg = tmp_path / "claude_desktop_config.json"
    desktop_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "collide": {
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    gw_yaml = tmp_path / "imported" / "gateway.yaml"
    res = import_claude_desktop(desktop_cfg, out_gateway_path=gw_yaml, apply_replacement=False)
    assert res.discovered_servers == ("collide",)

    cfg = load_config(gw_yaml)
    gw = GatewayServer(cfg, config_dir=gw_yaml.parent)
    async with gw.lifespan_context():
        tools = gw.registry.catalog.tools
        assert any(t.name.startswith("collide__") for t in tools)


def test_container_packaging_and_static_secret_hygiene(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = Path(__file__).resolve().parents[2]
    dockerfile = (repo / "Dockerfile").read_text(encoding="utf-8")
    compose = (repo / "docker-compose.yml").read_text(encoding="utf-8")
    docker_yaml_text = (repo / "config" / "gateway.docker.yaml").read_text(encoding="utf-8")
    compose_data = yaml.safe_load(compose)

    assert "USER mcpgw" in dockerfile
    assert "/healthz" in dockerfile
    assert "LICENSE" in dockerfile
    assert "postgres" in compose and "redis" in compose and "gateway" in compose
    assert "mcpgw-dev-password" not in compose
    assert "mcpgw-dev-password" not in docker_yaml_text
    assert "replace-with-" not in compose

    sample_svc = compose_data["services"]["sample-upstream"]
    assert "./testfleet:/app/testfleet:ro" in sample_svc.get("volumes", [])
    assert "--http" in sample_svc.get("command", [])
    assert "--transport" not in sample_svc.get("command", [])

    mcpgw_svc = compose_data["services"]["mcpgw"]
    assert "./config/gateway.docker.yaml:/etc/mcpgw/gateway.yaml:ro" in mcpgw_svc.get("volumes", [])

    monkeypatch.setenv("DATABASE_URL", "postgresql://mcpgw:test-pass@postgres:5432/mcpgw")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("MCPGW_ADMIN_KEY_HASH", "sha256:" + ("a" * 64))
    docker_cfg = load_config(repo / "config" / "gateway.docker.yaml")
    assert docker_cfg.servers
    for srv in docker_cfg.servers:
        assert srv.transport == "http"
        assert srv.url is not None
        if srv.allow_private_networks:
            assert validate_upstream_url(
                srv.url,
                ssrf_protection=srv.ssrf_protection,
                allow_private_networks=srv.allow_private_networks,
                allow_loopback=srv.allow_loopback,
                resolver=lambda _host, _port: ["172.18.0.5"],
            ) == ["172.18.0.5"]
        else:
            assert srv.url.startswith("https://")
            assert srv.ssrf_protection is True

    src_root = repo / "src" / "mcpgw"
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "BEGIN PRIVATE KEY" not in text
        assert "sk-lf-" not in text
