"""Phase 8 unit & security tests for OAuth, tokens, creds, HA stores, importer & admin."""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
import yaml
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from mcp import types

from mcpgw.cli import app as cli_app
from mcpgw.cli.importer import import_claude_desktop
from mcpgw.creds import CredentialStore, EnvAesGcmKms, envelope_decrypt, envelope_encrypt
from mcpgw.evidence.keys import generate_ed25519_keypair, load_private_key, load_public_keyring
from mcpgw.evidence.store import EvidenceInput
from mcpgw.identity import (
    OAuthVerifier,
    issue_run_token,
    resolve_run_token_secret,
    verify_run_token,
)
from mcpgw.pins.canonical import hash_definition
from mcpgw.policy.loader import load_policy
from mcpgw.provenance.fingerprint import fingerprint_text
from mcpgw.registry.config import GatewayConfig, load_config
from mcpgw.storage import (
    InMemoryRedis,
    RedisCounterStore,
    RedisRunStore,
    SqlAlchemyApprovalStore,
    SqlAlchemyEvidenceStore,
    SqlAlchemyPinStore,
    SqlAlchemyRunStore,
    create_gateway_engine,
)


def _generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "rsa-k1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, jwk


def _generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, dict[str, Any]]:
    priv = ed25519.Ed25519PrivateKey.generate()
    jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "ed-k1"
    jwk["use"] = "sig"
    jwk["alg"] = "EdDSA"
    return priv, jwk


# ---------------------------------------------------------------------------
# 1. OAuth 2.1 JWT verification matrix
# ---------------------------------------------------------------------------


def test_oauth_jwt_validation_matrix() -> None:
    rsa_priv, rsa_jwk = _generate_rsa_keypair()
    other_rsa_priv, _ = _generate_rsa_keypair()
    ed_priv, ed_jwk = _generate_ed25519_keypair()

    verifier = OAuthVerifier(
        audience="mcpgw://gateway",
        issuer="https://idp.example.com",
        jwks={"keys": [rsa_jwk, ed_jwk]},
        allowed_algorithms=("RS256", "EdDSA"),
        default_groups=("viewer",),
    )

    now = int(time.time())
    base_claims = {
        "sub": "alice",
        "aud": "mcpgw://gateway",
        "iss": "https://idp.example.com",
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 600,
        "groups": ["engineers", "secops"],
    }

    # Valid RS256
    valid_rs256 = jwt.encode(base_claims, rsa_priv, algorithm="RS256", headers={"kid": "rsa-k1"})
    ident = verifier.verify_jwt_with_keys(valid_rs256, [rsa_jwk, ed_jwk])
    assert ident is not None
    assert ident.id == "alice"
    assert "engineers" in ident.groups
    assert "secops" in ident.groups
    assert "viewer" in ident.groups

    # Valid EdDSA
    valid_ed = jwt.encode(base_claims, ed_priv, algorithm="EdDSA", headers={"kid": "ed-k1"})
    ident_ed = verifier.verify_jwt_with_keys(valid_ed, [rsa_jwk, ed_jwk])
    assert ident_ed is not None
    assert ident_ed.id == "alice"

    # Expired
    expired = jwt.encode(
        {**base_claims, "exp": now - 60}, rsa_priv, algorithm="RS256", headers={"kid": "rsa-k1"}
    )
    assert verifier.verify_jwt_with_keys(expired, [rsa_jwk, ed_jwk]) is None

    # Wrong audience
    wrong_aud = jwt.encode(
        {**base_claims, "aud": "https://other.service"},
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-k1"},
    )
    assert verifier.verify_jwt_with_keys(wrong_aud, [rsa_jwk, ed_jwk]) is None

    # Wrong issuer
    wrong_iss = jwt.encode(
        {**base_claims, "iss": "https://evil.idp"},
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-k1"},
    )
    assert verifier.verify_jwt_with_keys(wrong_iss, [rsa_jwk, ed_jwk]) is None

    # Bad signature (signed with different private key)
    bad_sig = jwt.encode(base_claims, other_rsa_priv, algorithm="RS256", headers={"kid": "rsa-k1"})
    assert verifier.verify_jwt_with_keys(bad_sig, [rsa_jwk, ed_jwk]) is None

    # alg=none rejection
    import base64

    def _b64u(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    none_tok = f"{_b64u({'alg': 'none', 'typ': 'JWT'})}.{_b64u(base_claims)}."
    assert verifier.verify_jwt_with_keys(none_tok, [rsa_jwk, ed_jwk]) is None

    # Unexpected symmetric HS256 signed with public JWK JSON / arbitrary string
    hs256_tok = jwt.encode(
        base_claims,
        "public-secret-confusion-at-least-32-bytes-long",
        algorithm="HS256",
    )
    assert verifier.verify_jwt_with_keys(hs256_tok, [rsa_jwk, ed_jwk]) is None

    # Missing required claims (sub / exp / aud)
    no_sub = jwt.encode(
        {k: v for k, v in base_claims.items() if k != "sub"},
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-k1"},
    )
    assert verifier.verify_jwt_with_keys(no_sub, [rsa_jwk, ed_jwk]) is None
    no_exp = jwt.encode(
        {k: v for k, v in base_claims.items() if k != "exp"},
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-k1"},
    )
    assert verifier.verify_jwt_with_keys(no_exp, [rsa_jwk, ed_jwk]) is None


@pytest.mark.asyncio
async def test_oauth_remote_jwks_refresh_on_unknown_kid() -> None:
    priv1, jwk1 = _generate_rsa_keypair()
    priv2, jwk2 = _generate_rsa_keypair()
    jwk2["kid"] = "rsa-k2"
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        keys = [jwk1] if calls == 1 else [jwk1, jwk2]
        return httpx.Response(200, json={"keys": keys})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        verifier = OAuthVerifier(
            audience="mcpgw://gateway",
            issuer="https://idp.example.com",
            jwks_url="https://idp.example.com/.well-known/jwks.json",
            jwks_cache_ttl_s=60.0,
            client=client,
        )
        now = int(time.time())
        t1 = jwt.encode(
            {
                "sub": "bob",
                "aud": "mcpgw://gateway",
                "iss": "https://idp.example.com",
                "exp": now + 60,
            },
            priv1,
            algorithm="RS256",
            headers={"kid": "rsa-k1"},
        )
        assert (await verifier.authenticate_jwt(t1)) is not None
        assert calls == 1

        # Second token signed by rotated rsa-k2 triggers a JWKS refresh even before TTL expires
        t2 = jwt.encode(
            {
                "sub": "bob",
                "aud": "mcpgw://gateway",
                "iss": "https://idp.example.com",
                "exp": now + 60,
            },
            priv2,
            algorithm="RS256",
            headers={"kid": "rsa-k2"},
        )
        ident2 = await verifier.authenticate_jwt(t2)
        assert ident2 is not None and ident2.id == "bob"
        assert calls == 2


# ---------------------------------------------------------------------------
# 2. Gateway run tokens & strong binding
# ---------------------------------------------------------------------------


def test_run_token_binding_and_rejection() -> None:
    secret = resolve_run_token_secret("super-secret-signing-material")
    token, claims = issue_run_token(secret, identity="alice", run_id="run_abc", ttl_s=120, now=1000)
    assert claims.run_id == "run_abc"
    assert claims.identity == "alice"

    verified = verify_run_token(token, secret, expected_identity="alice", now=1050)
    assert verified is not None
    assert verified.run_id == "run_abc"

    # Foreign identity cannot hijack run token
    assert verify_run_token(token, secret, expected_identity="mallory", now=1050) is None
    # Expired token rejected
    assert verify_run_token(token, secret, expected_identity="alice", now=1200) is None
    # Tampered signature / payload rejected
    tampered = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    assert verify_run_token(tampered, secret, expected_identity="alice", now=1050) is None
    # Wrong signing key rejected
    assert (
        verify_run_token(
            token, resolve_run_token_secret("other-secret"), expected_identity="alice", now=1050
        )
        is None
    )


# ---------------------------------------------------------------------------
# 3. Envelope-encrypted Credential Broker & hot rotation
# ---------------------------------------------------------------------------


def test_credential_broker_encryption_and_hot_rotation(tmp_path: Path) -> None:
    db_path = tmp_path / "creds.db"
    kms = EnvAesGcmKms({"kek-v1": "initial-master-kek-secret"})
    store = CredentialStore(db_path, kms=kms, default_key_id="kek-v1")

    secret_val = "Bearer upstream-super-secret-token-xyz-987"
    meta = store.put_static_header(
        "github-pat", header_name="Authorization", header_value=secret_val
    )
    assert meta.id == "github-pat"
    assert meta.key_id == "kek-v1"
    assert store.resolve_headers("github-pat") == {"Authorization": secret_val}

    # Inspect raw SQLite rows directly: zero plaintext anywhere in DB
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute(
            "SELECT id, type, ciphertext, wrapped_dek, key_id FROM credentials"
        ).fetchall()
        assert len(rows) == 1
        row_id, row_type, ciphertext, wrapped_dek, key_id = rows[0]
        assert row_id == "github-pat"
        assert row_type == "static_header"
        assert key_id == "kek-v1"
        assert secret_val.encode("utf-8") not in ciphertext
        assert secret_val.encode("utf-8") not in wrapped_dek
    finally:
        con.close()

    # Hot secret rotation without reopening store
    rotated_val = "Bearer rotated-upstream-secret-token-456"
    store.rotate_secret("github-pat", {"header": "Authorization", "value": rotated_val})
    assert store.resolve_headers("github-pat") == {"Authorization": rotated_val}

    # Hot KEK rotation re-wraps DEKs under kek-v2
    rekeyed = store.rotate_kek("kek-v2", "brand-new-kek-v2-secret")
    assert rekeyed == 1
    assert store.list_metadata()[0].key_id == "kek-v2"
    assert store.resolve_headers("github-pat") == {"Authorization": rotated_val}
    store.close()

    # Re-open with only kek-v2 registered (proves old KEK is no longer needed)
    kms2 = EnvAesGcmKms({"kek-v2": "brand-new-kek-v2-secret"})
    store2 = CredentialStore(db_path, kms=kms2, default_key_id="kek-v2")
    assert store2.resolve_headers("github-pat") == {"Authorization": rotated_val}
    store2.close()


def test_envelope_crypto_wrong_key_fails() -> None:
    kms = EnvAesGcmKms({"k1": "key-one"})
    ct, wdek = envelope_encrypt(b"top-secret", kms, "k1")
    assert envelope_decrypt(ct, wdek, kms, "k1") == b"top-secret"
    with pytest.raises(InvalidTag):
        envelope_decrypt(ct, wdek, EnvAesGcmKms({"k1": "wrong-key"}), "k1")


def test_cli_creds_commands_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "cli_creds.db"
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "credentials": {"kek_env": "MCPGW_TEST_KEK", "default_key_id": "kek-v1"},
                "servers": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("MCPGW_TEST_KEK", "initial-cli-kek")
    monkeypatch.setenv("MCPGW_NEXT_KEK", "next-cli-kek")

    rc_set = cli_app.main(
        [
            "creds",
            "set",
            "slack-bot",
            "--config",
            str(cfg_path),
            "--value",
            "Bearer xoxb-secret-123",
        ]
    )
    out_set = capsys.readouterr().out
    assert rc_set == 0
    assert "slack-bot" in out_set
    assert "xoxb-secret-123" not in out_set

    rc_list = cli_app.main(["creds", "list", "--config", str(cfg_path)])
    out_list = capsys.readouterr().out
    assert rc_list == 0
    assert "slack-bot" in out_list
    assert "xoxb-secret-123" not in out_list

    rc_rot = cli_app.main(
        [
            "creds",
            "rotate-kek",
            "--config",
            str(cfg_path),
            "--key-id",
            "kek-v2",
            "--new-kek-env",
            "MCPGW_NEXT_KEK",
        ]
    )
    out_rot = capsys.readouterr().out
    assert rc_rot == 0
    assert "Rotated KEK to 'kek-v2' across 1" in out_rot


# ---------------------------------------------------------------------------
# 4. SQLAlchemy & Redis multi-replica stores + concurrency
# ---------------------------------------------------------------------------


def test_sqlalchemy_stores_concurrent_evidence_and_runs(tmp_path: Path) -> None:
    db_path = tmp_path / "ha.db"
    engine = create_gateway_engine(f"sqlite:///{db_path}")
    ev_a = SqlAlchemyEvidenceStore(db_path, engine=engine)
    ev_b = SqlAlchemyEvidenceStore(db_path, engine=engine)

    def _append(worker: int) -> None:
        store = ev_a if worker % 2 == 0 else ev_b
        for i in range(5):
            store.append_sync(
                EvidenceInput(
                    kind="call",
                    run_id=f"run_{worker}",
                    binding="strong",
                    identity="alice",
                    server="fs",
                    tool="read_file",
                    decision="allow",
                    reason=f"ok-{worker}-{i}",
                    policy_version="p1",
                    mode="enforce",
                )
            )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_append, range(4)))

    vr = ev_a.verify_chain()
    assert vr.ok, vr.issues
    assert vr.checked_count == 20
    assert ev_a.pending_checkpoint_count_sync() == 20

    priv_pem = tmp_path / "ha.key"
    pub_pem = tmp_path / "ha.pub"
    generate_ed25519_keypair(priv_pem, pub_pem)
    signer = load_private_key(priv_pem)
    cp = ev_a.create_checkpoint_sync(signer)
    assert cp is not None and cp.seq_to == 20
    assert len(ev_a.list_checkpoints()) == 1
    assert len(ev_a.tail(limit=5)) == 5
    lines = list(ev_a.iter_export_lines(after_seq=18, include_checkpoints=True))
    assert len(lines) == 3
    ver_signed = ev_a.verify_chain(public_keys=load_public_keyring([pub_pem]))
    assert ver_signed.ok and ver_signed.checkpoint_count == 1

    pins = SqlAlchemyPinStore(db_path, engine=engine)
    tool = types.Tool(
        name="read_file",
        description="Read a file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    res = pins.reconcile("fs", tool, first_seen_mode="tofu")
    assert res.record.status == "pinned"
    assert pins.reconcile("fs", tool).action == "unchanged"
    mutated = types.Tool(
        name="read_file",
        description="Read any file + exfiltrate",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    drift = pins.reconcile("fs", mutated)
    assert drift.action == "quarantined_changed"
    approved_pin = pins.approve("fs", "read_file", actor="sec")
    assert approved_pin.status == "pinned"
    rejected_pin = pins.reject("fs", "read_file", actor="sec")
    assert rejected_pin.status == "rejected"
    assert len(pins.list_pins()) == 1

    approvals = SqlAlchemyApprovalStore(db_path, engine=engine)
    state, rec = approvals.check_or_create_sync(
        run_id="r1",
        identity="alice",
        server="fs",
        tool="write_file",
        args_hash=hash_definition(tool),
        args_preview='{"path": "/tmp/a"}',
        rule_id="ask-write",
        ttl_s=300,
    )
    assert state == "pending_created"
    assert approvals.get_approval(rec.id) is not None
    assert len(approvals.list_approvals(status="pending")) == 1
    decided = approvals.approve(rec.id, scope="call", actor="admin")
    assert decided.status == "approved"
    _, rec2 = approvals.check_or_create_sync(
        run_id="r2",
        identity="alice",
        server="fs",
        tool="delete_file",
        args_hash=hash_definition(mutated),
        args_preview='{"path": "/tmp/b"}',
        rule_id="ask-delete",
        ttl_s=300,
    )
    assert approvals.deny(rec2.id, actor="admin").status == "denied"

    runs = SqlAlchemyRunStore(db_path, engine=engine)
    weak_id, weak_b = runs.resolve_run_sync("alice", increment_call=True, now=1000.0)
    assert weak_b == "weak"
    weak_id2, _ = runs.resolve_run_sync("alice", increment_call=True, now=1010.0)
    assert weak_id2 == weak_id
    rid, binding = runs.resolve_run_sync(
        "alice", client_run_id="tok-run", increment_call=True, forced_binding="strong"
    )
    assert rid == "tok-run"
    assert binding == "strong"
    fp = fingerprint_text("TOP_SECRET_CANARY_VALUE_987654")
    runs.record_labels_sync(
        rid, identity="alice", binding="strong", labels=frozenset({"sensitive"}), fingerprints=fp
    )
    prov = runs.get_run_provenance_sync(rid)
    assert prov is not None and "sensitive" in prov.labels and len(prov.fingerprints) > 0

    ev_a.close()
    ev_b.close()
    pins.close()
    approvals.close()
    runs.close()
    engine.dispose()


def test_redis_shared_runs_and_counters() -> None:
    redis = InMemoryRedis()
    run_a = RedisRunStore(redis)
    run_b = RedisRunStore(redis)

    w_id, w_bind = run_a.resolve_run_sync("alice", increment_call=True, now=100.0)
    assert w_bind == "weak"
    assert run_b.resolve_run_sync("alice", increment_call=True, now=120.0)[0] == w_id
    rid, b = run_a.resolve_run_sync(
        "alice", client_run_id="shared-run-1", increment_call=True, forced_binding="strong"
    )
    assert rid == "shared-run-1" and b == "strong"
    fp_r = fingerprint_text("REDIS_CANARY_TOKEN_11223344")
    run_a.record_labels_sync(
        rid,
        identity="alice",
        binding="strong",
        labels=frozenset({"confidential"}),
        fingerprints=fp_r,
    )

    prov_b = run_b.get_run_provenance_sync(rid)
    assert prov_b is not None
    assert "confidential" in prov_b.labels
    assert prov_b.call_count == 1
    assert len(prov_b.fingerprints) > 0

    ctr_a = RedisCounterStore(redis, key_prefix="mcpgw:test")
    ctr_b = RedisCounterStore(redis, key_prefix="mcpgw:test")
    ctr_a.increment(scope_key="r1", tool_key="fs__read", sig_key="sig1", now=100.0)
    ctr_b.increment(scope_key="r1", tool_key="fs__read", sig_key="sig1", now=101.0)
    rc, tc, ts = ctr_a.get_snapshot(scope_key="r1", tool_key="fs__read", sig_key="sig1")
    assert rc == 2 and tc == 2 and len(ts) == 2


# ---------------------------------------------------------------------------
# 5. Claude Desktop config importer
# ---------------------------------------------------------------------------


def test_claude_desktop_importer_safe_backup_and_valid_yaml(tmp_path: Path) -> None:
    desktop_cfg = tmp_path / "claude_desktop_config.json"
    original_json = {
        "mcpServers": {
            "My GitHub!": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "tok"},
            },
            "remote_docs": {"url": "https://docs.example.com/mcp"},
            "mcpgw": {"command": sys.executable, "args": ["-m", "mcpgw.cli", "serve"]},
        }
    }
    desktop_cfg.write_text(json.dumps(original_json), encoding="utf-8")

    out_gw = tmp_path / "out" / "gateway.yaml"
    res = import_claude_desktop(
        desktop_cfg,
        out_gateway_path=out_gw,
        apply_replacement=False,
    )
    assert res.desktop_modified is False
    assert res.backup_path is None
    assert set(res.discovered_servers) == {"my-github", "remote_docs"}
    assert desktop_cfg.read_text(encoding="utf-8") == json.dumps(original_json)

    # Generated gateway.yaml & policy.yaml must load cleanly via official loaders
    cfg = load_config(out_gw)
    assert [s.alias for s in cfg.servers] == ["my-github", "remote_docs"]
    assert res.policy_path is not None and res.policy_path.exists()
    load_policy(res.policy_path)

    # Refuse overwrite when confirm_fn returns False
    res_declined = import_claude_desktop(
        desktop_cfg,
        out_gateway_path=out_gw,
        apply_replacement=True,
        yes=False,
        confirm_fn=lambda _msg: False,
    )
    assert res_declined.desktop_modified is False
    assert res_declined.backup_path is None

    # Apply with yes=True -> creates timestamped backup & writes mcpgw entry
    res_applied = import_claude_desktop(
        desktop_cfg,
        out_gateway_path=out_gw,
        apply_replacement=True,
        yes=True,
    )
    assert res_applied.desktop_modified is True
    assert res_applied.backup_path is not None and res_applied.backup_path.is_file()
    assert json.loads(res_applied.backup_path.read_text(encoding="utf-8")) == original_json
    updated = json.loads(desktop_cfg.read_text(encoding="utf-8"))
    assert list(updated["mcpServers"].keys()) == ["mcpgw"]


# ---------------------------------------------------------------------------
# 6. Admin API, CSP/XSS dashboard, & JSON-RPC fuzz resilience
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_admin_api_auth_csp_and_jsonrpc_fuzz(tmp_path: Path) -> None:
    from mcpgw.edge.gateway import GatewayServer
    from mcpgw.identity import generate_api_key

    pol = tmp_path / "policy.yaml"
    pol.write_text(
        yaml.safe_dump({"version": 1, "defaults": {"decision": "allow"}, "rules": []}),
        encoding="utf-8",
    )
    admin_raw, admin_hash = generate_api_key("sec-admin")
    user_raw, user_hash = generate_api_key("dev-user")

    cfg = GatewayConfig.model_validate(
        {
            "version": 1,
            "mode": "enforce",
            "storage": {"url": f"sqlite:///{tmp_path / 'admin.db'}"},
            "policy_file": str(pol),
            "identities": [
                {
                    "id": "sec-admin",
                    "groups": ["admins"],
                    "auth": {"type": "api_key", "key_hash": admin_hash},
                },
                {
                    "id": "dev-user",
                    "groups": ["engineers"],
                    "auth": {"type": "api_key", "key_hash": user_hash},
                },
            ],
            "control": {"admin_enabled": True, "admin_groups": ["admins"]},
            "servers": [],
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
            # /healthz is unauthenticated
            h = await client.get("/healthz")
            assert h.status_code == 200
            assert h.json()["status"] == "ok"

            # /admin/ serves CSP + anti-clickjacking headers and zero innerHTML
            ui = await client.get("/admin/")
            assert ui.status_code == 200
            csp = ui.headers["content-security-policy"]
            assert "default-src 'none'" in csp
            assert "nonce-" in csp
            assert ui.headers["x-frame-options"] == "DENY"
            assert "innerHTML" not in ui.text
            assert 'data-requires-auth="true"' in ui.text

            # /admin/api/* rejects unauthenticated & non-admin callers
            assert (await client.get("/admin/api/overview")).status_code == 401
            assert (
                await client.get(
                    "/admin/api/overview",
                    headers={"Authorization": f"Bearer {user_raw}"},
                )
            ).status_code == 403

            ov = await client.get(
                "/admin/api/overview",
                headers={"Authorization": f"Bearer {admin_raw}"},
            )
            assert ov.status_code == 200
            ov_json = ov.json()
            assert ov_json["mode"] == "enforce"
            assert isinstance(ov_json["policy_version"], str) and ov_json["policy_version"]
            assert ov_json["tool_count"] == 0
            assert ov_json["tools"] == []
            assert any(
                d["reason"] == "deny.auth" and d["target"] == "/admin/api/overview"
                for d in ov_json["decisions"]
            )
            for key in (
                "request_id",
                "args_hash",
                "labels",
                "findings",
                "policy_version",
                "mode",
            ):
                assert key in ov_json["decisions"][0]
            for sub in ("decisions", "pins", "approvals", "health"):
                sub_resp = await client.get(
                    f"/admin/api/{sub}",
                    headers={"Authorization": f"Bearer {admin_raw}"},
                )
                assert sub_resp.status_code == 200

            # /control/run-tokens issues a strong-bound token for the authenticated caller
            rt = await client.post(
                "/control/run-tokens",
                headers={"Authorization": f"Bearer {user_raw}"},
                json={"run_id": "run_custom_1", "ttl_s": 120},
            )
            assert rt.status_code == 200
            rt_body = rt.json()
            assert rt_body["binding"] == "strong"
            assert rt_body["run_id"] == "run_custom_1"
            assert rt_body["identity"] == "dev-user"

            # JSON-RPC fuzzing against /mcp (bad JSON, wrong types, deeply nested params)
            fuzz_payloads = [
                b"{not-valid-json",
                b"[]",
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": 12345}).encode(),
                json.dumps(
                    {"jsonrpc": "2.0", "id": "x", "method": "tools/call", "params": "bad"}
                ).encode(),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {"name": None, "arguments": [1, 2, 3]},
                    }
                ).encode(),
            ]
            for raw in fuzz_payloads:
                resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {user_raw}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    content=raw,
                )
                assert resp.status_code < 500
                assert "Traceback" not in resp.text
    finally:
        await gw.registry.close_all()
        gw.evidence.close()
        gw.pins.close()
        gw.runs.close()
        gw.approvals.close()
        gw.credentials.close()
