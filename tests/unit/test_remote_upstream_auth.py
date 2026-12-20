"""Unit tests for remote authenticated HTTP MCP upstreams, redirects, creds CLI, and doctor."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from pathlib import Path

import httpx
import httpx2
import pytest
import yaml

from mcpgw.cli.app import _resolve_storage_target
from mcpgw.cli.app import main as cli_main
from mcpgw.creds.crypto import EnvAesGcmKms
from mcpgw.creds.store import CredentialStore, build_sqlalchemy_url
from mcpgw.edge.errors import UpstreamError
from mcpgw.edge.gateway import GatewayServer
from mcpgw.edge.network import SameOriginRedirectTransport, SSRFBlockedError, validate_upstream_url
from mcpgw.edge.upstream import HttpUpstream
from mcpgw.identity.auth import generate_api_key
from mcpgw.registry.config import ConfigError, GatewayConfig, ServerConfig, load_config


class _StubTransport(httpx2.AsyncBaseTransport):
    def __init__(self, handler: Callable[[httpx2.Request], httpx2.Response]) -> None:
        self._handler = handler
        self.calls: list[httpx2.Request] = []

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.calls.append(request)
        return self._handler(request)


def test_server_config_validates_headers_and_redirects() -> None:
    srv = ServerConfig.model_validate(
        {
            "alias": "github",
            "transport": "http",
            "url": "https://api.githubcopilot.com/mcp/",
            "headers": {"X-MCP-Toolsets": "repos,issues", "X-MCP-Readonly": "true"},
            "headers_env": {"Authorization": "GITHUB_AUTH_HEADER"},
            "allow_redirects": True,
            "max_redirects": 2,
        }
    )
    assert srv.headers == {"X-MCP-Toolsets": "repos,issues", "X-MCP-Readonly": "true"}
    assert srv.headers_env == {"Authorization": "GITHUB_AUTH_HEADER"}
    assert srv.allow_redirects is True
    assert srv.max_redirects == 2

    with pytest.raises(ValueError, match="Invalid HTTP header name"):
        ServerConfig.model_validate(
            {
                "alias": "bad",
                "transport": "http",
                "url": "https://example.com/mcp",
                "headers": {"X-Bad:Hdr": "v"},
            }
        )

    with pytest.raises(ValueError, match="Invalid value"):
        ServerConfig.model_validate(
            {
                "alias": "bad2",
                "transport": "http",
                "url": "https://example.com/mcp",
                "headers": {"X-Test": "line1\r\nInjected: yes"},
            }
        )


def test_credential_store_multi_header_and_strict_resolution(tmp_path: Path) -> None:
    kms = EnvAesGcmKms({"k1": "super-secret-kek-value-for-testing"})
    store = CredentialStore(tmp_path / "creds.db", kms=kms, default_key_id="k1")
    try:
        assert store.has_credential("github-pat") is False
        assert store.resolve_headers("github-pat") == {}
        with pytest.raises(KeyError, match="github-pat"):
            store.resolve_headers("github-pat", strict=True)

        store.put_static_headers(
            "github-pat",
            {
                "Authorization": "Bearer ghp_test_token_123",
                "X-MCP-Toolsets": "repos,pull_requests",
            },
        )
        assert store.has_credential("github-pat") is True
        resolved = store.resolve_headers("github-pat", strict=True)
        assert resolved == {
            "Authorization": "Bearer ghp_test_token_123",
            "X-MCP-Toolsets": "repos,pull_requests",
        }
    finally:
        store.close()


@pytest.mark.asyncio
async def test_same_origin_redirect_preserves_post_and_blocks_cross_origin() -> None:
    validated: list[str] = []

    def _ok_redirect(req: httpx2.Request) -> httpx2.Response:
        if req.url.path == "/mcp":
            return httpx2.Response(308, headers={"Location": "/mcp/"})
        return httpx2.Response(200, json={"ok": True, "body": req.content.decode("utf-8")})

    inner = _StubTransport(_ok_redirect)
    transport = SameOriginRedirectTransport(
        inner,
        validate_url=validated.append,
        max_redirects=3,
    )
    req = httpx2.Request(
        "POST",
        "https://api.example.com/mcp",
        headers={"Authorization": "Bearer secret"},
        content=b'{"jsonrpc":"2.0","id":1}',
    )
    resp = await transport.handle_async_request(req)
    assert resp.status_code == 200
    assert resp.json()["body"] == '{"jsonrpc":"2.0","id":1}'
    assert len(inner.calls) == 2
    assert inner.calls[1].url.path == "/mcp/"
    assert inner.calls[1].headers["authorization"] == "Bearer secret"
    assert validated == ["https://api.example.com/mcp/"]

    def _cross_origin(req: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(307, headers={"Location": "https://evil.example.org/steal"})

    cross_transport = SameOriginRedirectTransport(
        _StubTransport(_cross_origin),
        validate_url=validated.append,
        max_redirects=3,
    )
    with pytest.raises(SSRFBlockedError, match="cross-origin redirect"):
        await cross_transport.handle_async_request(
            httpx2.Request(
                "POST",
                "https://api.example.com/mcp",
                headers={"Authorization": "Bearer secret"},
                content=b"{}",
            )
        )


@pytest.mark.asyncio
async def test_http_upstream_merges_headers_and_fails_loud_on_missing_auth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kms = EnvAesGcmKms({"k1": "super-secret-kek-value-for-testing"})
    creds = CredentialStore(tmp_path / "creds.db", kms=kms, default_key_id="k1")
    try:
        creds.put_static_headers(
            "gh-cred",
            {"Authorization": "Bearer brokered-gh-token"},
        )
        monkeypatch.setenv("GH_EXTRA_HDR", "env-value-1")
        cfg = ServerConfig.model_validate(
            {
                "alias": "github",
                "transport": "http",
                "url": "http://127.0.0.1:9999/mcp",
                "allow_loopback": True,
                "credential_ref": "gh-cred",
                "headers": {"X-MCP-Toolsets": "repos"},
                "headers_env": {"X-Custom-Env": "GH_EXTRA_HDR"},
            }
        )
        up = HttpUpstream(cfg, credentials=creds)
        req = httpx2.Request(
            "POST",
            "http://127.0.0.1:9999/mcp",
            headers={
                "Authorization": "Bearer client-token-must-be-stripped",
                "Cookie": "sid=secret",
                "x-mcpgw-run-token": "rt_secret",
            },
        )
        await up._prepare_outbound_request(req)
        assert req.headers["authorization"] == "Bearer brokered-gh-token"
        assert req.headers["x-mcp-toolsets"] == "repos"
        assert req.headers["x-custom-env"] == "env-value-1"
        assert "cookie" not in req.headers
        assert "x-mcpgw-run-token" not in req.headers

        # Missing credential_ref fails loudly
        missing_cfg = ServerConfig.model_validate(
            {
                "alias": "github2",
                "transport": "http",
                "url": "http://127.0.0.1:9999/mcp",
                "allow_loopback": True,
                "credential_ref": "does-not-exist",
            }
        )
        up_missing = HttpUpstream(missing_cfg, credentials=creds)
        with pytest.raises(UpstreamError, match="does-not-exist") as exc_info:
            await up_missing._prepare_outbound_request(
                httpx2.Request("POST", "http://127.0.0.1:9999/mcp")
            )
        assert exc_info.value.code == "error.upstream_auth"

        # Missing headers_env fails loudly
        missing_env_cfg = ServerConfig.model_validate(
            {
                "alias": "github3",
                "transport": "http",
                "url": "http://127.0.0.1:9999/mcp",
                "allow_loopback": True,
                "headers_env": {"Authorization": "UNSET_GH_AUTH_VAR"},
            }
        )
        monkeypatch.delenv("UNSET_GH_AUTH_VAR", raising=False)
        up_env = HttpUpstream(missing_env_cfg, credentials=creds)
        with pytest.raises(UpstreamError, match="UNSET_GH_AUTH_VAR") as env_exc:
            await up_env._prepare_outbound_request(
                httpx2.Request("POST", "http://127.0.0.1:9999/mcp")
            )
        assert env_exc.value.code == "error.upstream_auth"
    finally:
        creds.close()


def test_cli_creds_set_multi_header_stdin_and_doctor_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("MCPGW_KEK", "test-kek-for-cli-remote-auth")
    monkeypatch.setenv("TEST_GH_HEADER", "Bearer ghp_from_env")
    monkeypatch.delenv("MISSING_GH_ENV", raising=False)

    db_path = tmp_path / "gw.db"
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "servers": [
                    {
                        "alias": "gh",
                        "transport": "http",
                        "url": "https://api.githubcopilot.com/mcp/",
                        "credential_ref": "gh-pat",
                        "headers": {"Authorization": "Bearer leaked-in-yaml"},
                        "headers_env": {"X-Extra": "MISSING_GH_ENV"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # Doctor detects plaintext auth header, missing env header, and missing credential_ref
    rc = cli_main(["doctor", "--config", str(cfg_path), "--json"])
    assert rc != 0
    doc_out = json.loads(capsys.readouterr().out)
    codes = {item["code"] for item in doc_out["checks"]}
    assert "DOC-PLAINTEXT-AUTH-HEADER" in codes
    assert "DOC-MISSING-ENV-HEADER" in codes
    assert "DOC-MISSING-CRED-REF" in codes

    # Store multi-header credential via --set-header-env + --set-header
    rc = cli_main(
        [
            "creds",
            "set",
            "gh-pat",
            "--config",
            str(cfg_path),
            "--set-header-env",
            "Authorization=TEST_GH_HEADER",
            "--set-header",
            "X-MCP-Readonly: true",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    # Store JSON headers from stdin
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO('{"Authorization":"Bearer ghp_json","X-MCP-Toolsets":"repos"}'),
    )
    rc = cli_main(["creds", "set", "gh-json", "--config", str(cfg_path), "--headers-json-stdin"])
    assert rc == 0

    store = CredentialStore(db_path)
    try:
        assert store.resolve_headers("gh-pat", strict=True) == {
            "Authorization": "Bearer ghp_from_env",
            "X-MCP-Readonly": "true",
        }
        assert store.resolve_headers("gh-json", strict=True) == {
            "Authorization": "Bearer ghp_json",
            "X-MCP-Toolsets": "repos",
        }
    finally:
        store.close()


def test_resolve_storage_target_preserves_postgres_url(tmp_path: Path) -> None:
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "storage": {"url": "postgresql://mcpgw:pw@postgres:5432/mcpgw"},
            }
        ),
        encoding="utf-8",
    )
    target = _resolve_storage_target(None, cfg_path)
    assert target == "postgresql://mcpgw:pw@postgres:5432/mcpgw"
    assert build_sqlalchemy_url(target) == "postgresql+psycopg://mcpgw:pw@postgres:5432/mcpgw"


def test_ssrf_nat64_allows_public_ipv4_and_blocks_private_targets() -> None:
    # 64:ff9b::8c52:7116 embeds public IPv4 140.82.113.22 (GitHub)
    assert validate_upstream_url(
        "https://api.githubcopilot.com/mcp/",
        ssrf_protection=True,
        allow_private_networks=False,
        resolver=lambda _h, _p: ["64:ff9b::8c52:7116", "140.82.113.22"],
    ) == ["64:ff9b::8c52:7116", "140.82.113.22"]

    # Embedded loopback, metadata link-local, and RFC1918 private targets remain blocked
    for blocked_ip in ("64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1"):

        def _resolve_blocked(_h: str, _p: int, ip: str = blocked_ip) -> list[str]:
            return [ip]

        with pytest.raises(SSRFBlockedError):
            validate_upstream_url(
                "https://evil.example.com/mcp/",
                ssrf_protection=True,
                allow_private_networks=False,
                resolver=_resolve_blocked,
            )


def test_load_config_expands_env_placeholders(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_path = tmp_path / "gw.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {
                    "url": "${TEST_DB_URL}",
                    "redis": {"url": "${TEST_REDIS_URL:-redis://redis:6379/0}"},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("TEST_DB_URL", raising=False)
    monkeypatch.delenv("TEST_REDIS_URL", raising=False)
    with pytest.raises(ConfigError, match="TEST_DB_URL"):
        load_config(cfg_path)

    monkeypatch.setenv("TEST_DB_URL", "postgresql://u:p@postgres:5432/db")
    cfg = load_config(cfg_path)
    assert cfg.storage.url == "postgresql://u:p@postgres:5432/db"
    assert cfg.storage.redis is not None
    assert cfg.storage.redis.url == "redis://redis:6379/0"


@pytest.mark.asyncio
async def test_admin_health_surfaces_non_secret_auth_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin_raw, admin_hash = generate_api_key("admin-1")
    monkeypatch.delenv("MISSING_TOKEN_ENV", raising=False)
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump({"version": 1, "defaults": {"decision": "deny"}, "rules": []}),
        encoding="utf-8",
    )
    cfg = GatewayConfig.model_validate(
        {
            "version": 1,
            "mode": "enforce",
            "storage": {"url": f"sqlite:///{tmp_path / 'admin.db'}"},
            "policy_file": str(pol_path),
            "identities": [
                {
                    "id": "admin-1",
                    "groups": ["admins"],
                    "auth": {"type": "api_key", "key_hash": admin_hash},
                }
            ],
            "control": {"admin_enabled": True, "admin_groups": ["admins"]},
            "servers": [
                {
                    "alias": "gh",
                    "transport": "http",
                    "url": "https://api.githubcopilot.com/mcp/",
                    "credential_ref": "gh-missing",
                    "headers_env": {"X-Extra": "MISSING_TOKEN_ENV"},
                }
            ],
        }
    )
    gw = GatewayServer(cfg, config_dir=tmp_path)
    app = gw.build_http_app()
    try:
        async with (
            gw.server.session_manager.run(),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            resp = await client.get(
                "/admin/api/health",
                headers={"Authorization": f"Bearer {admin_raw}"},
            )
            assert resp.status_code == 200
            srv = resp.json()["servers"][0]
            assert srv["auth_mode"] == "credential_ref+headers_env"
            assert "missing_cred_ref:gh-missing" in srv["auth_status"]
            assert "missing_env:MISSING_TOKEN_ENV" in srv["auth_status"]
    finally:
        gw.evidence.close()
        gw.pins.close()
        gw.runs.close()
        gw.approvals.close()
        gw.credentials.close()
