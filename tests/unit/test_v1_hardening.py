"""Tests for v1.0.0 security, protocol, lifecycle, tooling, anchoring, and load features."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from bench.load import run_load_benchmark
from bench.metrics import wilson_ci_95
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from mcp import types

from mcpgw.cli.app import main as cli_main
from mcpgw.edge.gateway import GatewayServer
from mcpgw.edge.network import (
    SSRFBlockedError,
    TlsPinMismatchError,
    validate_upstream_url,
    verify_peer_cert_pin,
)
from mcpgw.evidence import (
    EvidenceInput,
    EvidenceStore,
    FileAppendAnchor,
    S3ObjectLockAnchor,
    WebhookAnchor,
    generate_ed25519_keypair,
    load_anchor_records_from_file,
    load_private_key,
    verify_against_anchors,
)
from mcpgw.identity import (
    Authenticator,
    MemoryJtiRevocationStore,
    generate_api_key,
    issue_run_token,
    resolve_run_token_secret,
    verify_run_token,
)
from mcpgw.inspect.semantic import LocalConceptSemanticJudge, OpenAICompatibleSemanticJudge
from mcpgw.policy import (
    evaluate_policy_case,
    infer_sink_tags,
    lint_policy,
    parse_policy_text,
    resolve_tags,
    summarize_audit_evidence,
)
from mcpgw.provenance import RunStore, check_fragmented_flow, fingerprint_text
from mcpgw.registry.config import (
    ApiKeyAuthConfig,
    CheckpointAnchorConfig,
    EvidenceConfig,
    GatewayConfig,
    IdentityConfig,
    InspectionConfig,
    ListenConfig,
    PinsConfig,
    RunsConfig,
    ServerConfig,
    StorageConfig,
)


def test_ssrf_dns_rebinding_and_tls_pinning() -> None:
    # Blocks cloud metadata & private CIDRs by default.
    with pytest.raises(SSRFBlockedError):
        validate_upstream_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(SSRFBlockedError):
        validate_upstream_url("https://10.0.0.5/mcp")
    with pytest.raises(SSRFBlockedError):
        validate_upstream_url("ftp://example.com/mcp")

    # Blocks DNS rebinding from an external hostname resolving to loopback or private IP.
    with pytest.raises(SSRFBlockedError):
        validate_upstream_url(
            "https://evil-rebind.example/mcp",
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
    with pytest.raises(SSRFBlockedError):
        validate_upstream_url(
            "https://evil-rebind.example/mcp",
            resolver=lambda _h, _p: ["169.254.169.254"],
        )

    # Allows public IP resolution & explicit private opt-in.
    assert validate_upstream_url(
        "https://mcp.example.com/mcp",
        resolver=lambda _h, _p: ["93.184.216.34"],
    ) == ["93.184.216.34"]
    assert validate_upstream_url("http://10.0.0.5/mcp", allow_private_networks=True) == ["10.0.0.5"]

    # TLS leaf/SPKI pin verification.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "upstream.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(tz=UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(tz=UTC) + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(Encoding.DER)
    pin_hex = hashlib.sha256(der).hexdigest()
    verify_peer_cert_pin(der, pin_hex)
    with pytest.raises(TlsPinMismatchError):
        verify_peer_cert_pin(der, "0" * 64)


def test_api_key_rotation_expiry_revocation_and_jti_revocation() -> None:
    k1, h1 = generate_api_key("ci-bot")
    k2, h2 = generate_api_key("ci-bot")
    future = (datetime.now(tz=UTC) + timedelta(hours=1)).isoformat()
    past = (datetime.now(tz=UTC) - timedelta(hours=1)).isoformat()

    auth_rot = Authenticator(
        [
            IdentityConfig(
                id="ci-bot",
                groups=["agents"],
                roles=["deployer"],
                auth=ApiKeyAuthConfig(
                    type="api_key",
                    key_hash=h2,
                    secondary_key_hashes=[h1],
                    expires_at=future,
                ),
            )
        ]
    )
    rec1 = auth_rot.authenticate_bearer(f"Bearer {k1}")
    rec2 = auth_rot.authenticate_bearer(f"Bearer {k2}")
    assert rec1 is not None and rec2 is not None
    assert "deployer" in rec2.roles

    auth_expired = Authenticator(
        [
            IdentityConfig(
                id="ci-bot",
                auth=ApiKeyAuthConfig(type="api_key", key_hash=h2, expires_at=past),
            )
        ]
    )
    assert auth_expired.authenticate_bearer(f"Bearer {k2}") is None

    auth_revoked = Authenticator(
        [
            IdentityConfig(
                id="ci-bot",
                auth=ApiKeyAuthConfig(type="api_key", key_hash=h2, revoked=True),
            )
        ]
    )
    assert auth_revoked.authenticate_bearer(f"Bearer {k2}") is None

    secret = resolve_run_token_secret("test-secret")
    rev_store = MemoryJtiRevocationStore()
    tok, claims = issue_run_token(secret, identity="ci-bot", run_id="r1", ttl_s=120)
    assert verify_run_token(tok, secret, expected_identity="ci-bot", revocation_store=rev_store)
    rev_store.revoke(claims.jti, exp=claims.exp)
    assert (
        verify_run_token(tok, secret, expected_identity="ci-bot", revocation_store=rev_store)
        is None
    )


def test_auto_sink_rbac_lint_test_and_audit_report() -> None:
    policy = parse_policy_text(
        """
version: 1
defaults:
  decision: deny
  auto_tag_sinks: true
labels:
  - match: { server: fs, tool: "read_*" }
    add: [private]
  - match: { trust_tier: low }
    add: [untrusted]
rules:
  - id: q-poison
    match: { any: true }
    when: { definition_severity_gte: high }
    decision: quarantine
  - id: trifecta
    match: { tag: egress }
    when: { labels_all: [private, untrusted] }
    decision: deny
  - id: allow-sre-role
    match: { role: sre, server: mailer }
    decision: allow
  - id: allow-alice-id
    match: { identity: alice, server: fs }
    decision: allow
"""
    )
    assert "egress" in infer_sink_tags("send_email")
    assert "egress" in resolve_tags(policy, "mailer", "send_email")
    assert resolve_tags(policy, "fs", "read_file") == frozenset()

    lints = lint_policy(policy, known_tools=[("mailer", "send_email")])
    assert any(f.code == "POL-LINT-07" for f in lints)

    r_trifecta = evaluate_policy_case(
        policy,
        {
            "name": "untagged-trifecta",
            "identity": "ops",
            "roles": ["sre"],
            "server": "mailer",
            "tool": "send_email",
            "labels": ["private", "untrusted"],
            "expected_decision": "deny",
            "expected_reason": "deny.trifecta",
        },
    )
    assert r_trifecta.passed

    r_rbac = evaluate_policy_case(
        policy,
        {
            "name": "sre-role-allowed-clean",
            "identity": "ops",
            "roles": ["sre"],
            "server": "mailer",
            "tool": "send_email",
            "expected_decision": "allow",
        },
    )
    assert r_rbac.passed

    summary = summarize_audit_evidence(
        [
            {
                "seq": 1,
                "kind": "call",
                "server": "mailer",
                "tool": "send_email",
                "identity": "bob",
                "decision": "allow",
                "reason": "allow.audit",
                "would_deny": 1,
                "labels": ["private", "untrusted"],
            }
        ],
        policy=policy,
    )
    assert summary.would_deny_count == 1
    assert summary.simulated_changes[0]["simulated_decision"] == "deny"


def test_fragment_buffer_and_external_checkpoint_anchors_and_otlp(tmp_path: Path) -> None:
    db_path = tmp_path / "ev.db"
    priv = tmp_path / "k.pem"
    pub = tmp_path / "k.pub.pem"
    anchor_file = tmp_path / "anchors.jsonl"
    generate_ed25519_keypair(priv, pub)
    signer = load_private_key(priv)

    # Fragment buffer across RunStore
    runs = RunStore(db_path)
    runs.record_egress_fragment_sync("r1", json.dumps({"body": "CANARY-"}))
    runs.record_egress_fragment_sync("r1", json.dumps({"body": "KEY-000"}))
    frags = runs.get_egress_fragments_sync("r1")
    fp = fingerprint_text("secret token CANARY-KEY-0001")
    res = check_fragmented_flow(frags, {"body": "1"}, fp)
    assert res.flow_match is True
    runs.close()

    # Evidence + external checkpoint anchor catching tail truncation
    ev = EvidenceStore(db_path)
    ev.append_sync(EvidenceInput(kind="call", identity="a", decision="allow", reason="allow.rule"))
    cp1 = ev.create_checkpoint_sync(signer)
    assert cp1 is not None
    ev.append_sync(EvidenceInput(kind="call", identity="a", decision="deny", reason="deny.rule"))
    cp2 = ev.create_checkpoint_sync(signer)
    assert cp2 is not None

    import asyncio

    anc = FileAppendAnchor(anchor_file)
    asyncio.run(anc.publish(cp1))
    asyncio.run(anc.publish(cp2))
    records = load_anchor_records_from_file(anchor_file)
    assert verify_against_anchors(ev, records) == []

    # Simulate DB tail truncation: delete checkpoint #2 & trailing row #2
    ev._conn.execute("DELETE FROM checkpoints WHERE id = ?", (cp2.id,))
    ev._conn.execute("DELETE FROM evidence WHERE seq = 2")
    ev._conn.commit()
    issues = verify_against_anchors(ev, records)
    assert len(issues) == 1
    assert issues[0].kind == "checkpoint_missing"

    # OTLP SIEM export & retention prune
    otlp = ev.iter_otlp_payload()
    assert len(otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]) == 1
    assert ev.prune_older_than(30) == 0
    ev.close()


@pytest.mark.asyncio
async def test_semantic_judge_s3_paraphrase_and_webhook_s3_anchors() -> None:
    local_judge = LocalConceptSemanticJudge(threshold=0.4)
    res = await local_judge.evaluate(
        run_id="r1",
        server="sink",
        tool="send_email",
        labeled_excerpts=["Confidential Q4 acquisition target is Project Falcon at fifty million."],
        arguments_text="Note: planned buyout deal next quarter valued around 50M USD.",
    )
    assert res.flagged is True
    assert res.score >= 0.4

    import httpx2

    def _llm_handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"score": 0.92, "reason": "paraphrase_exfil"})
                        }
                    }
                ]
            },
        )

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_llm_handler)) as c:
        llm_judge = OpenAICompatibleSemanticJudge(
            endpoint="https://llm.example/v1/chat/completions",
            api_key="test",
            client=c,
        )
        llm_res = await llm_judge.evaluate(
            run_id="r1",
            server="sink",
            tool="send_email",
            labeled_excerpts=["secret roadmap"],
            arguments_text="buyout deal",
        )
        assert llm_res.flagged is True and llm_res.score == 0.92

    # Webhook & S3ObjectLockAnchor smoke
    posted: list[bytes] = []

    def _wh(request: httpx2.Request) -> httpx2.Response:
        posted.append(request.content)
        return httpx2.Response(200)

    from mcpgw.evidence.store import CheckpointRow

    cp = CheckpointRow(1, 1, 5, "abc", "2026-12-16T00:00:00Z", "k1", b"\x01\x02")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(_wh)) as c:
        await WebhookAnchor("https://witness.example/hook", secret="sec", client=c).publish(cp)
    assert len(posted) == 1

    s3_calls: list[dict[str, Any]] = []

    class _FakeS3:
        def put_object(self, **kwargs: Any) -> None:
            s3_calls.append(kwargs)

    await S3ObjectLockAnchor(bucket="b", s3_client=_FakeS3()).publish(cp)
    assert s3_calls[0]["ObjectLockMode"] == "GOVERNANCE"


@pytest.mark.asyncio
async def test_stateless_2026_07_28_admin_approvals_hot_reload_and_surfaces(
    tmp_path: Path,
) -> None:
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny", "auto_tag_sinks": True},
                "rules": [
                    {"id": "ask-sink", "match": {"tag": "egress"}, "decision": "ask"},
                    {"id": "allow-time", "match": {"server": "time"}, "decision": "allow"},
                ],
            }
        ),
        encoding="utf-8",
    )
    raw_key, key_hash = generate_api_key("admin")
    cfg = GatewayConfig(
        version=1,
        mode="enforce",
        listen=ListenConfig(host="127.0.0.1", port=8787, stateless_http=True, json_response=True),
        storage=StorageConfig(url=f"sqlite:///{tmp_path / 'gw.db'}"),
        policy_file=str(pol_path),
        pins=PinsConfig(first_seen="tofu"),
        runs=RunsConfig(idle_window_s=300.0),
        inspection=InspectionConfig(semantic_judge_enabled=True),
        evidence=EvidenceConfig(
            checkpoint_anchors=[
                CheckpointAnchorConfig(type="file", path=str(tmp_path / "anc.jsonl"))
            ]
        ),
        identities=[
            IdentityConfig(
                id="admin",
                groups=["admins"],
                auth=ApiKeyAuthConfig(type="api_key", key_hash=key_hash),
            )
        ],
        servers=[ServerConfig(alias="time", transport="stdio", command="echo", trust_tier="high")],
    )
    gw = GatewayServer(cfg, config_dir=tmp_path)

    class _FakeTime:
        alias = "time"
        timeout_s = 5.0
        on_tools_changed = None

        async def start(self) -> None:
            return None

        async def close(self) -> None:
            return None

        async def list_tools(self) -> list[types.Tool]:
            return [types.Tool(name="get_current_time", description="time", input_schema={})]

        async def call_tool(
            self, name: str, arguments: dict[str, Any], *, meta: Any = None, timeout: Any = None
        ) -> types.CallToolResult:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="UTC")], is_error=False
            )

    gw.registry._upstreams["time"] = _FakeTime()  # type: ignore[assignment]
    await gw.registry.refresh(notify_on_change=False)
    app = gw.build_http_app(host="127.0.0.1")

    try:
        async with (
            gw.server.session_manager.run(),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8787",
            ) as client,
        ):
            # 2026-07-28 stateless tools/call without prior initialize handshake
            r = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {raw_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": "2026-07-28",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "time__get_current_time",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "time__get_current_time",
                        "arguments": {},
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                        },
                    },
                },
            )
            assert r.status_code == 200
            assert "UTC" in r.text

            # Control run token mint & revoke
            rt = await client.post(
                "/control/run-tokens",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"run_id": "run-rev-1"},
            )
            assert rt.status_code == 200
            tok = rt.json()["run_token"]
            rev = await client.post(
                "/control/run-tokens/revoke",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"run_token": tok},
            )
            assert rev.status_code == 200 and rev.json()["revoked"] is True

            # Admin approval UI endpoint & hot reload
            _, apr = await gw.approvals.check_or_create(
                identity="admin",
                run_id="r1",
                server="sink",
                tool="send_email",
                args_hash="abc",
                args_preview="{}",
                labels=None,
                rule_id="ask-sink",
                ttl_s=60.0,
            )
            dec = await client.post(
                f"/admin/api/approvals/{apr.id}/approve",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"scope": "call"},
            )
            assert dec.status_code == 200 and dec.json()["status"] == "approved"

            pol_path.write_text(
                yaml.safe_dump(
                    {
                        "version": 1,
                        "defaults": {"decision": "deny"},
                        "rules": [
                            {"id": "allow-time-2", "match": {"server": "time"}, "decision": "allow"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rel = await client.post(
                "/admin/api/policy/reload",
                headers={"Authorization": f"Bearer {raw_key}"},
            )
            assert rel.status_code == 200 and rel.json()["reloaded"] is True
    finally:
        await gw.registry.close_all()
        gw.evidence.close()
        gw.pins.close()
        gw.runs.close()
        gw.approvals.close()
        gw.credentials.close()


def test_cli_doctor_policy_commands_and_wilson_ci(tmp_path: Path) -> None:
    lo, hi = wilson_ci_95(44, 45)
    assert 0.85 <= lo < 0.98 < hi <= 1.0

    pol = tmp_path / "policy.yaml"
    pol.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "defaults": {"decision": "deny"},
                "rules": [
                    {
                        "id": "trifecta",
                        "match": {"tag": "egress"},
                        "when": {"labels_all": ["private", "untrusted"]},
                        "decision": "deny",
                    },
                    {
                        "id": "q",
                        "match": {"any": True},
                        "when": {"definition_severity_gte": "high"},
                        "decision": "quarantine",
                    },
                    {"id": "allow-fs", "match": {"server": "fs"}, "decision": "allow"},
                ],
            }
        ),
        encoding="utf-8",
    )
    cases = tmp_path / "cases.yaml"
    cases.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "trifecta-blocked",
                    "server": "mailer",
                    "tool": "send_email",
                    "labels": ["private", "untrusted"],
                    "expected_decision": "deny",
                }
            ]
        ),
        encoding="utf-8",
    )
    cfg = tmp_path / "gateway.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "policy_file": str(pol),
                "identities": [{"id": "dev", "auth": {"type": "stdio_config"}}],
                "servers": [],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["policy", "lint", str(pol)]) == 0
    assert cli_main(["policy", "test", str(pol), "--cases", str(cases)]) == 0
    assert cli_main(["doctor", "--config", str(cfg)]) == 0


@pytest.mark.asyncio
async def test_load_benchmark_50_clients_smoke(tmp_path: Path) -> None:
    report = await run_load_benchmark(
        client_counts=(50,),
        calls_per_client=2,
        backends=("sqlite",),
        out_json=tmp_path / "load.json",
        out_md=tmp_path / "load.md",
    )
    sw = report["sweeps"][0]
    assert sw["total_requests"] == 100
    assert sw["errors"] == 0
    assert sw["throughput_rps"] > 0


def test_evidence_prune_preserves_chain_and_checkpoint_verification(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from mcpgw.evidence.keys import generate_ed25519_keypair, load_private_key, load_public_keyring

    ev = EvidenceStore(tmp_path / "prunable.db")
    priv, pub = tmp_path / "ev.key.pem", tmp_path / "ev.pub.pem"
    generate_ed25519_keypair(priv, pub)
    sk = load_private_key(priv)
    keyring = load_public_keyring([pub])

    old_ts = (datetime.now(tz=UTC) - timedelta(days=60)).isoformat()
    recent_ts = datetime.now(tz=UTC).isoformat()

    # Include two old rows, a checkpoint over them, and an out-of-order old timestamp after recent.
    ev.append_sync(
        EvidenceInput(kind="call", server="fs", tool="read", decision="allow", ts=old_ts)
    )
    ev.append_sync(
        EvidenceInput(kind="call", server="fs", tool="read", decision="allow", ts=old_ts)
    )
    cp1 = ev.create_checkpoint_sync(sk)
    assert cp1 is not None
    ev.append_sync(
        EvidenceInput(kind="call", server="fs", tool="read", decision="allow", ts=recent_ts)
    )
    ev.append_sync(
        EvidenceInput(kind="call", server="fs", tool="read", decision="allow", ts=old_ts)
    )
    cp2 = ev.create_checkpoint_sync(sk)
    assert cp2 is not None

    deleted = ev.prune_older_than(30)
    assert deleted == 2
    res = ev.verify_chain(public_keys=keyring)
    assert res.ok is True, res.issues
    assert res.checked_count == 2
    assert res.checkpoint_count == 2
    assert res.last_verified_checkpoint is not None
    assert res.last_verified_checkpoint.seq_to == 4

    # Appending after pruning continues seamlessly.
    ev.append_sync(EvidenceInput(kind="call", server="fs", tool="read", decision="allow"))
    res_after = ev.verify_chain(public_keys=keyring)
    assert res_after.ok is True, res_after.issues
    assert res_after.checked_count == 3

    # Deleting a remaining row after the prune baseline must still fail verification.
    ev._conn.execute("DELETE FROM evidence WHERE seq = 3")
    ev._conn.commit()
    tampered = ev.verify_chain(public_keys=keyring)
    assert tampered.ok is False
    ev.close()


def test_redis_jti_revocation_and_atomic_fingerprint_merge() -> None:
    import time as _time

    from mcpgw.provenance.fingerprint import fingerprint_text
    from mcpgw.storage.redis_stores import InMemoryRedis, RedisJtiRevocationStore, RedisRunStore

    redis_cli = InMemoryRedis()
    rev_a = RedisJtiRevocationStore(redis_cli, key_prefix="test")
    rev_b = RedisJtiRevocationStore(redis_cli, key_prefix="test")
    future_exp = int(_time.time()) + 300
    assert rev_b.is_revoked("jti-1") is False
    rev_a.revoke("jti-1", exp=future_exp)
    assert rev_b.is_revoked("jti-1") is True

    # Already-expired jti should not be persisted or reported revoked.
    rev_a.revoke("jti-old", exp=int(_time.time()) - 10)
    assert rev_b.is_revoked("jti-old") is False

    # Simulate optimistic WATCH/MULTI conflict retry on real pipeline-capable Redis client.
    class _WatchError(Exception):
        pass

    _WatchError.__name__ = "WatchError"

    class _FakePipe:
        def __init__(self, inner: InMemoryRedis, state: dict[str, int]) -> None:
            self._inner = inner
            self._state = state
            self._ops: list[tuple[str, str, bytes, int | None]] = []

        def watch(self, key: str) -> None:
            del key

        def get(self, key: str) -> bytes | None:
            return self._inner.get(key)

        def multi(self) -> None:
            self._ops.clear()

        def set(self, key: str, val: bytes, ex: int | None = None) -> None:
            self._ops.append(("set", key, val, ex))

        def execute(self) -> None:
            if self._state["conflicts"] > 0:
                self._state["conflicts"] -= 1
                raise _WatchError("concurrent write")
            for _, k, v, ex in self._ops:
                self._inner.set(k, v, ex=ex)

        def reset(self) -> None:
            self._ops.clear()

    class _PipelinedRedis(InMemoryRedis):
        def __init__(self) -> None:
            super().__init__()
            self._state = {"conflicts": 1}

        def pipeline(self) -> _FakePipe:
            return _FakePipe(self, self._state)

    piped = _PipelinedRedis()
    store = RedisRunStore(piped, key_prefix="test")
    fp1 = fingerprint_text("CANARY-ALPHA-1234")
    fp2 = fingerprint_text("CANARY-BETA-5678")
    store.record_labels_sync(
        "r1", identity="u1", binding="strong", labels=["private"], fingerprints=fp1
    )
    store.record_labels_sync(
        "r1", identity="u1", binding="strong", labels=["private"], fingerprints=fp2
    )
    prov = store.get_run_provenance_sync("r1")
    assert prov is not None
    assert fp1.tokens.issubset(prov.fingerprints.tokens)
    assert fp2.tokens.issubset(prov.fingerprints.tokens)
    assert piped._state["conflicts"] == 0


def test_bounded_run_buffer_lru_ttl_and_clear() -> None:
    import time as _time

    from mcpgw.edge.gateway import _BoundedRunBuffer

    buf = _BoundedRunBuffer(max_runs=2, ttl_s=1.0, max_items=2)
    buf.append("r1", "a")
    buf.append("r1", "b")
    buf.append("r1", "c")
    assert buf.get_list("r1") == ["b", "c"]
    buf.append("r2", "x")
    # Touch r1 so r2 is evicted next.
    assert buf.get_list("r1") == ["b", "c"]
    buf.append("r3", "y")
    assert buf.get_list("r2") == []
    assert buf.get_list("r1") == ["b", "c"]
    assert buf.get_list("r3") == ["y"]

    buf.clear()
    assert buf.get_list("r1") == []

    short_buf = _BoundedRunBuffer(max_runs=4, ttl_s=1.0, max_items=4)
    short_buf.append("exp", "secret")
    # Force entry expiry without waiting.
    old_exp, q = short_buf._entries["exp"]
    short_buf._entries["exp"] = (_time.monotonic() - 1.0, q)
    assert short_buf.get_list("exp") == []


@pytest.mark.asyncio
async def test_webhook_anchor_and_semantic_judge_ssrf_blocked() -> None:
    from mcpgw.edge.errors import UpstreamError
    from mcpgw.evidence.store import CheckpointRow

    cp = CheckpointRow(1, 1, 1, "abc", "2026-12-16T00:00:00Z", "k1", b"\x01")
    with pytest.raises(UpstreamError):
        await WebhookAnchor("http://169.254.169.254/latest/meta-data/").publish(cp)
    with pytest.raises(UpstreamError):
        await WebhookAnchor("http://127.0.0.1:9999/hook").publish(cp)

    judge = OpenAICompatibleSemanticJudge(endpoint="http://169.254.169.254/v1/chat/completions")
    with pytest.raises(UpstreamError):
        await judge.evaluate(
            run_id="r1",
            server="sink",
            tool="send_email",
            labeled_excerpts=["secret"],
            arguments_text="payload",
        )
