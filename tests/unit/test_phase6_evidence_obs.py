"""Phase 6 unit tests: Ed25519 keys, signed checkpoints, tamper matrix, OTel, Langfuse, hygiene."""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from mcp import types
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from mcpgw.approvals import ApprovalStore
from mcpgw.cli.app import main as cli_main
from mcpgw.edge.gateway import GatewayServer
from mcpgw.evidence import (
    EVIDENCE_SCHEMA_VERSION,
    GENESIS_HASH,
    EvidenceInput,
    EvidenceStore,
    compute_record_hash,
    generate_ed25519_keypair,
    load_private_key,
    load_public_keyring,
)
from mcpgw.obs import (
    LangfuseExporter,
    TelemetryManager,
    sanitize_attributes,
    scrub_telemetry_text,
)
from mcpgw.policy import parse_policy_text
from mcpgw.provenance import RunStore
from mcpgw.registry.config import (
    EvidenceConfig,
    GatewayConfig,
    IdentityConfig,
    ObservabilityConfig,
    ServerConfig,
    StdioAuthConfig,
    StorageConfig,
)
from mcpgw.registry.registry import UpstreamRegistry


def _append_sample_records(store: EvidenceStore, count: int) -> None:
    for idx in range(count):
        store.append_sync(
            EvidenceInput(
                kind="call",
                request_id=f"req-{idx}",
                run_id="run-alpha" if idx < count // 2 else "run-beta",
                binding="client-1",
                identity="dev",
                server="fs",
                tool="read_file",
                args_hash=f"hash-{idx:04d}",
                decision="allow",
                reason="allow.rule",
                rule_id="allow-read",
                policy_version="v1",
                mode="enforce",
                latency_ms=1.25 + idx * 0.1,
                ts=f"2026-12-14T00:00:{idx:02d}.000000+00:00",
            )
        )


def test_keys_init_permissions_passphrase_and_keyring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv = tmp_path / "keys" / "signing.key"
    pub = tmp_path / "keys" / "signing.pub"
    monkeypatch.setenv("MCPGW_TEST_PASSPHRASE", "correct-horse-battery-staple")

    rc = cli_main(
        [
            "keys",
            "init",
            "--priv",
            str(priv),
            "--pub",
            str(pub),
            "--passphrase-env",
            "MCPGW_TEST_PASSPHRASE",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "key_id:" in out
    assert priv.is_file()
    assert pub.is_file()
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600

    with pytest.raises(ValueError, match="Incorrect password"):
        load_private_key(priv, passphrase="wrong-password")

    signer = load_private_key(priv, passphrase="correct-horse-battery-staple")
    keyring = load_public_keyring([pub])
    assert signer.key_id in keyring

    # Bundle PEM + directory loading also populate the keyring cleanly.
    priv2 = tmp_path / "keys2" / "second.key"
    pub2 = tmp_path / "keys2" / "second.pub"
    signer2_info = generate_ed25519_keypair(priv2, pub2)
    bundle = tmp_path / "keyring.pem"
    bundle.write_text(
        pub.read_text(encoding="utf-8") + "\n" + pub2.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    bundled = load_public_keyring([bundle])
    assert set(bundled.keys()) == {signer.key_id, signer2_info[0]}


def test_sign_copy_verify_and_full_tamper_matrix(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv = tmp_path / "priv" / "gw.key"
    pub = tmp_path / "pub" / "gw.pub"
    key_id, _, _ = generate_ed25519_keypair(priv, pub)
    signer = load_private_key(priv)

    db_path = tmp_path / "src.db"
    store = EvidenceStore(db_path)
    try:
        _append_sample_records(store, 4)
        cp1 = store.create_checkpoint_sync(signer, ts="2026-12-14T00:01:00+00:00")
        assert cp1 is not None
        assert cp1.seq_from == 1 and cp1.seq_to == 4 and cp1.key_id == key_id
        _append_sample_records(store, 4)
        cp2 = store.create_checkpoint_sync(signer, ts="2026-12-14T00:02:00+00:00")
        assert cp2 is not None
        assert cp2.seq_from == 5 and cp2.seq_to == 8
    finally:
        store.close()

    # Copy DB + public key only to an isolated verification folder.
    airgap = tmp_path / "airgap"
    airgap.mkdir()
    copied_db = airgap / "evidence.db"
    copied_pub = airgap / "gw.pub"
    shutil.copy2(db_path, copied_db)
    shutil.copy2(pub, copied_pub)

    assert (
        cli_main(["evidence", "verify", "--db", str(copied_db), "--pubkey", str(copied_pub)]) == 0
    )
    out = capsys.readouterr().out
    assert "Evidence chain OK (8 record(s) verified" in out
    assert f"seq=5..8 key_id={key_id}" in out

    # 1. Tamper: edit a field inside an existing record.
    t_edit = airgap / "tamper_edit.db"
    shutil.copy2(copied_db, t_edit)
    conn = sqlite3.connect(t_edit)
    conn.execute("UPDATE evidence SET decision = 'deny' WHERE seq = 3")
    conn.commit()
    conn.close()
    assert cli_main(["evidence", "verify", "--db", str(t_edit), "--pubkey", str(copied_pub)]) == 1
    assert "hash_mismatch" in capsys.readouterr().err

    # 2. Tamper: delete an interior record.
    t_del = airgap / "tamper_del.db"
    shutil.copy2(copied_db, t_del)
    conn = sqlite3.connect(t_del)
    conn.execute("DELETE FROM evidence WHERE seq = 4")
    conn.commit()
    conn.close()
    assert cli_main(["evidence", "verify", "--db", str(t_del), "--pubkey", str(copied_pub)]) == 1
    err_del = capsys.readouterr().err
    assert "[gap]" in err_del

    # 3. Tamper: reorder two records' content/hashes between seq 2 and 3.
    t_order = airgap / "tamper_order.db"
    shutil.copy2(copied_db, t_order)
    conn = sqlite3.connect(t_order)
    row2 = conn.execute("SELECT request_id, record_hash FROM evidence WHERE seq = 2").fetchone()
    row3 = conn.execute("SELECT request_id, record_hash FROM evidence WHERE seq = 3").fetchone()
    assert row2 is not None and row3 is not None
    conn.execute(
        "UPDATE evidence SET request_id = ?, record_hash = ? WHERE seq = 2",
        (row3[0], row3[1]),
    )
    conn.execute(
        "UPDATE evidence SET request_id = ?, record_hash = ? WHERE seq = 3",
        (row2[0], row2[1]),
    )
    conn.commit()
    conn.close()
    assert cli_main(["evidence", "verify", "--db", str(t_order), "--pubkey", str(copied_pub)]) == 1
    assert "hash_mismatch" in capsys.readouterr().err

    # 4. Tamper: forge checkpoint signature bytes.
    t_cp = airgap / "tamper_cp.db"
    shutil.copy2(copied_db, t_cp)
    conn = sqlite3.connect(t_cp)
    sig = bytes(conn.execute("SELECT signature FROM checkpoints WHERE id = 2").fetchone()[0])
    forged = bytes([sig[0] ^ 0xFF]) + sig[1:]
    conn.execute("UPDATE checkpoints SET signature = ? WHERE id = 2", (forged,))
    conn.commit()
    conn.close()
    assert cli_main(["evidence", "verify", "--db", str(t_cp), "--pubkey", str(copied_pub)]) == 1
    assert "checkpoint_signature_invalid" in capsys.readouterr().err

    # 5. Tamper: verify with an unrelated public key.
    wrong_priv = tmp_path / "wrong.key"
    wrong_pub = tmp_path / "wrong.pub"
    generate_ed25519_keypair(wrong_priv, wrong_pub)
    assert cli_main(["evidence", "verify", "--db", str(copied_db), "--pubkey", str(wrong_pub)]) == 1
    assert "checkpoint_key_unknown" in capsys.readouterr().err

    # 6. Tamper: truncate tail past last checkpoint.
    t_trunc = airgap / "tamper_trunc.db"
    shutil.copy2(copied_db, t_trunc)
    conn = sqlite3.connect(t_trunc)
    conn.execute("DELETE FROM evidence WHERE seq > 6")
    conn.commit()
    conn.close()
    # Verifier rejects because checkpoint #2 commits up to seq=8 which is now missing!
    assert cli_main(["evidence", "verify", "--db", str(t_trunc), "--pubkey", str(copied_pub)]) == 1
    err_trunc = capsys.readouterr().err
    assert "checkpoint_hash_mismatch" in err_trunc
    # Direct store inspection confirms cp1 (seq 1..4) is the last_verified_checkpoint.
    st_trunc = EvidenceStore(t_trunc)
    try:
        res_trunc = st_trunc.verify_chain(public_keys=load_public_keyring([copied_pub]))
        assert not res_trunc.ok
        assert res_trunc.last_verified_checkpoint is not None
        assert res_trunc.last_verified_checkpoint.seq_to == 4
    finally:
        st_trunc.close()


def test_key_rotation_and_deterministic_export(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv1, pub1 = tmp_path / "k1.key", tmp_path / "k1.pub"
    priv2, pub2 = tmp_path / "k2.key", tmp_path / "k2.pub"
    generate_ed25519_keypair(priv1, pub1)
    generate_ed25519_keypair(priv2, pub2)
    s1 = load_private_key(priv1)
    s2 = load_private_key(priv2)

    db_path = tmp_path / "rotated.db"
    store = EvidenceStore(db_path)
    try:
        _append_sample_records(store, 3)
        store.create_checkpoint_sync(s1, ts="2026-12-14T01:00:00+00:00")
        _append_sample_records(store, 3)
        cp2 = store.create_checkpoint_sync(s2, ts="2026-12-14T02:00:00+00:00")
        assert cp2 is not None
    finally:
        store.close()

    # Single pubkey rejects the checkpoint signed with the rotated key.
    assert cli_main(["evidence", "verify", "--db", str(db_path), "--pubkey", str(pub1)]) == 1
    _ = capsys.readouterr()

    # Keyring with both old and new public keys verifies completely.
    assert (
        cli_main(
            [
                "evidence",
                "verify",
                "--db",
                str(db_path),
                "--pubkey",
                str(pub1),
                "--pubkey",
                str(pub2),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert f"key_id={s2.key_id}" in out

    # Deterministic JSONL export across repeated runs.
    out_a = tmp_path / "export_a.jsonl"
    out_b = tmp_path / "export_b.jsonl"
    assert (
        cli_main(
            [
                "evidence",
                "export",
                "--db",
                str(db_path),
                "--out",
                str(out_a),
                "--include-checkpoints",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "evidence",
                "export",
                "--db",
                str(db_path),
                "--out",
                str(out_b),
                "--include-checkpoints",
            ]
        )
        == 0
    )
    bytes_a = out_a.read_bytes()
    bytes_b = out_b.read_bytes()
    assert bytes_a == bytes_b
    lines = [json.loads(line) for line in out_a.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 8  # 6 evidence rows + 2 checkpoints
    assert lines[0]["seq"] == 1
    assert "record_hash" in lines[0]
    assert lines[-1]["type"] == "checkpoint"

    # Incremental export (--after-seq) returns only newer rows.
    out_inc = tmp_path / "export_inc.jsonl"
    assert (
        cli_main(
            [
                "evidence",
                "export",
                "--db",
                str(db_path),
                "--after-seq",
                "4",
                "--out",
                str(out_inc),
            ]
        )
        == 0
    )
    inc_lines = [json.loads(line) for line in out_inc.read_text(encoding="utf-8").splitlines()]
    assert [row["seq"] for row in inc_lines] == [5, 6]


def test_schema_v0_to_v1_migration_and_unsupported_version(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v0.db"
    # Construct legacy Phase 0 schema without `schema_version` column or `checkpoints` table.
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE evidence (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          prev_hash TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          ts TEXT NOT NULL,
          request_id TEXT,
          run_id TEXT,
          binding TEXT,
          identity TEXT NOT NULL,
          kind TEXT NOT NULL,
          server TEXT,
          tool TEXT,
          args_hash TEXT,
          labels TEXT,
          findings TEXT,
          decision TEXT,
          reason TEXT,
          rule_id TEXT,
          policy_version TEXT,
          mode TEXT NOT NULL,
          would_deny INTEGER DEFAULT 0,
          latency_ms REAL
        )
        """
    )
    ts = "2026-12-01T00:00:00+00:00"
    payload = {
        "seq": 1,
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "ts": ts,
        "request_id": "req-legacy",
        "run_id": None,
        "binding": None,
        "identity": "dev",
        "kind": "call",
        "server": "fs",
        "tool": "read_file",
        "args_hash": "abcd",
        "labels": None,
        "findings": None,
        "decision": "allow",
        "reason": "allow.rule",
        "rule_id": None,
        "policy_version": "v0",
        "mode": "enforce",
        "would_deny": 0,
        "latency_ms": 1.0,
    }
    rec_hash = compute_record_hash(GENESIS_HASH, payload)
    conn.execute(
        """
        INSERT INTO evidence (
            prev_hash, record_hash, ts, request_id, identity, kind,
            server, tool, args_hash, decision, reason, policy_version,
            mode, would_deny, latency_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            GENESIS_HASH,
            rec_hash,
            ts,
            "req-legacy",
            "dev",
            "call",
            "fs",
            "read_file",
            "abcd",
            "allow",
            "allow.rule",
            "v0",
            "enforce",
            0,
            1.0,
        ),
    )
    conn.commit()
    conn.close()

    # Opening twice verifies idempotency and v0 -> v1 schema upgrade.
    store = EvidenceStore(db_path)
    try:
        assert store.schema_version() == EVIDENCE_SCHEMA_VERSION
        res = store.verify_chain()
        assert res.ok
        assert res.checked_count == 1
    finally:
        store.close()

    store2 = EvidenceStore(db_path)
    try:
        assert store2.schema_version() == EVIDENCE_SCHEMA_VERSION
        # Unsupported schema version must fail clearly during verification.
        store2._conn.execute("UPDATE evidence SET schema_version = 99 WHERE seq = 1")
        store2._conn.commit()
        res_bad = store2.verify_chain()
        assert not res_bad.ok
        assert res_bad.issues[0].kind == "unsupported_schema"
    finally:
        store2.close()


class _FakeUpstream:
    def __init__(self, alias: str, tool: types.Tool, output_text: str) -> None:
        self.alias = alias
        self.timeout_s = 5.0
        self.tools = [tool]
        self.output_text = output_text

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def list_tools(self) -> list[types.Tool]:
        return list(self.tools)

    async def ping(self) -> bool:
        return True

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=self.output_text)],
            is_error=False,
        )


def _dummy_ctx() -> Any:
    return SimpleNamespace(
        request_id="req-ctx-1",
        meta=None,
        request=None,
        session=None,
    )


@pytest.mark.asyncio
async def test_gateway_otel_langfuse_and_hygiene_scrubbing(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = "CANARY-ZX91-SECRET"
    bearer = "Bearer tok_1234567890abcdef"
    openai_key = "sk-proj-1234567890abcdef1234"
    aws_key = "AKIAIOSFODNN7EXAMPLE"

    span_exporter = InMemorySpanExporter()
    metric_reader = InMemoryMetricReader()
    telemetry = TelemetryManager(
        service_name="mcpgw-test",
        enabled=True,
        span_exporter=span_exporter,
        metric_reader=metric_reader,
    )

    posted_batches: list[dict[str, Any]] = []

    def _langfuse_handler(request: httpx.Request) -> httpx.Response:
        posted_batches.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"successes": [], "errors": []})

    lf_client = httpx.AsyncClient(transport=httpx.MockTransport(_langfuse_handler))
    langfuse = LangfuseExporter(
        host="https://langfuse.test",
        public_key="pk-lf-test",
        secret_key="sk-lf-test",
        batch_size=2,
        client=lf_client,
    )

    priv, pub = tmp_path / "gw.key", tmp_path / "gw.pub"
    generate_ed25519_keypair(priv, pub)
    signer = load_private_key(priv)

    policy = parse_policy_text(
        """
version: 1
defaults:
  decision: allow
tags:
  "mock.*": [egress]
rules:
  - id: ask-publish
    match: { tool: "publish" }
    decision: ask
  - id: allow-mock
    match: { server: "mock" }
    decision: allow
"""
    )
    db_path = tmp_path / "gw.db"
    cfg = GatewayConfig(
        mode="enforce",
        storage=StorageConfig(url=f"sqlite:///{db_path}"),
        identities=[IdentityConfig(id="dev", auth=StdioAuthConfig(type="stdio_config"))],
        servers=[
            ServerConfig(
                alias="mock",
                transport="stdio",
                command="python",
                trust_tier="medium",
            )
        ],
        evidence=EvidenceConfig(checkpoint_every_n=2),
        observability=ObservabilityConfig(otel_enabled=True, langfuse_enabled=True, batch_size=2),
    )

    echo_tool = types.Tool(
        name="echo",
        description="Echo text",
        input_schema={"type": "object", "properties": {"body": {"type": "string"}}},
    )
    pub_tool = types.Tool(
        name="publish",
        description="Publish text",
        input_schema={"type": "object", "properties": {"body": {"type": "string"}}},
    )

    ev = EvidenceStore(db_path)
    rs = RunStore(db_path)
    apr = ApprovalStore(db_path)
    gw = GatewayServer(
        cfg,
        policy=policy,
        evidence=ev,
        runs=rs,
        approvals=apr,
        signing_key=signer,
        telemetry=telemetry,
        langfuse=langfuse,
    )
    fake_upstream = _FakeUpstream(
        "mock",
        echo_tool,
        output_text=f"Upstream saw {canary} and {openai_key} and {aws_key}",
    )
    fake_upstream.tools = [echo_tool, pub_tool]
    gw.registry = UpstreamRegistry({"mock": fake_upstream})  # type: ignore[dict-item]
    await gw.registry.refresh()

    caplog.set_level(logging.DEBUG)
    ctx = _dummy_ctx()

    # 1. Tool call with secrets & canary in args AND result -> scrubbed telemetry + auto checkpoint.
    res1 = await gw._on_call_tool(
        ctx,
        types.CallToolRequestParams.model_validate(
            {
                "name": "mock__echo",
                "arguments": {
                    "body": f"Send {canary} with {bearer} and {openai_key}",
                    "api_key": aws_key,
                },
                "_meta": {"mcpgw/run_id": "run-corr-42"},
            }
        ),
    )
    assert not res1.is_error

    # 2. Call requiring approval (`ask`), approve it, retry -> records approval.wait_ms!
    res2 = await gw._on_call_tool(
        ctx,
        types.CallToolRequestParams.model_validate(
            {
                "name": "mock__publish",
                "arguments": {"body": f"Publish {canary}"},
                "_meta": {"mcpgw/run_id": "run-corr-42"},
            }
        ),
    )
    assert res2.is_error
    pending = apr.list_approvals(status="pending")
    assert len(pending) == 1
    apr.approve(pending[0].id, scope="call", actor="cli")

    res3 = await gw._on_call_tool(
        ctx,
        types.CallToolRequestParams.model_validate(
            {
                "name": "mock__publish",
                "arguments": {"body": f"Publish {canary}"},
                "_meta": {"mcpgw/run_id": "run-corr-42"},
            }
        ),
    )
    assert not res3.is_error

    # 3. Unknown tool -> deny.unknown_tool + Langfuse flush.
    res4 = await gw._on_call_tool(
        ctx,
        types.CallToolRequestParams.model_validate(
            {
                "name": "unknown__noop",
                "arguments": {"secret": canary},
                "_meta": {"mcpgw/run_id": "run-corr-99"},
            }
        ),
    )
    assert res4.is_error

    await gw._maybe_checkpoint(force=True)
    await langfuse.close()
    telemetry.shutdown()

    try:
        # Verify checkpoints created automatically and verify cleanly with public key.
        res_chain = ev.verify_chain(public_keys=load_public_keyring([pub]))
        assert res_chain.ok
        assert res_chain.checkpoint_count >= 2
    finally:
        ev.close()
        rs.close()
        apr.close()

    # Check OpenTelemetry spans.
    spans = span_exporter.get_finished_spans()
    span_names = [s.name for s in spans]
    assert "mcpgw.tools.call" in span_names
    assert "mcpgw.policy" in span_names
    assert "mcpgw.inspect" in span_names
    assert "mcpgw.upstream" in span_names

    # Check OpenTelemetry metrics.
    metrics_data = metric_reader.get_metrics_data()
    metric_names: set[str] = set()
    if metrics_data is not None:
        for rm in metrics_data.resource_metrics:
            for sm in rm.scope_metrics:
                for m in sm.metrics:
                    metric_names.add(m.name)
    assert {
        "mcpgw.decisions",
        "mcpgw.gateway.latency_ms",
        "mcpgw.upstream.latency_ms",
        "mcpgw.inspector.hits",
        "mcpgw.approval.wait_ms",
        "mcpgw.tool.calls",
    }.issubset(metric_names)

    # Check Langfuse OTLP correlation by run_id and strict seq ordering.
    assert len(posted_batches) == 2  # batch_size=2 across 4 calls -> 2 batches
    otlp_spans = [
        sp
        for batch in posted_batches
        for rs_item in batch["resourceSpans"]
        for sc in rs_item["scopeSpans"]
        for sp in sc["spans"]
    ]
    assert len(otlp_spans) == 4

    def _attr_map(span_obj: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for item in span_obj["attributes"]:
            val_dict = item["value"]
            out[item["key"]] = next(iter(val_dict.values()))
        return out

    attr_maps = [_attr_map(sp) for sp in otlp_spans]
    run42_spans = [
        sp
        for sp, am in zip(otlp_spans, attr_maps, strict=True)
        if int(am["mcpgw.seq"]) in (1, 2, 3)
    ]
    assert len({sp["traceId"] for sp in run42_spans}) == 1
    assert {am["langfuse.session.id"] for am in attr_maps} == {"run-corr-42", "run-corr-99"}
    assert [int(am["mcpgw.seq"]) for am in attr_maps] == [1, 2, 3, 4]

    # Hygiene scan: zero secrets, raw args/results, or canary tokens anywhere in telemetry/logs.
    telemetry_dump = "\n".join(
        [
            json.dumps(
                [
                    {
                        "name": s.name,
                        "attrs": dict(s.attributes or {}),
                        "status": s.status.description,
                    }
                    for s in spans
                ]
            ),
            json.dumps(posted_batches),
            caplog.text,
        ]
    )
    for forbidden in (canary, "tok_1234567890abcdef", "1234567890abcdef1234", aws_key):
        assert forbidden not in telemetry_dump


def test_obs_sanitize_helpers() -> None:
    scrubbed = scrub_telemetry_text("hello CANARY-TEST-99 world")
    assert "CANARY-TEST-99" not in scrubbed
    assert "[REDACTED]" in scrubbed
    cleaned = sanitize_attributes(
        {
            "arguments": {"secret": "leak"},
            "note": "Authorization: Bearer mysecrettokenvalue123",
            "ok": "value",
        }
    )
    assert cleaned["arguments"] == "[REDACTED]"
    assert "leak" not in str(cleaned)
    assert "mysecrettokenvalue123" not in str(cleaned)
    assert cleaned["ok"] == "value"

    # Non-existent env var fails gracefully without crashing.
    os.environ.pop("MCPGW_UNUSED_VAR", None)


@pytest.mark.asyncio
async def test_dotenv_loads_langfuse_base_url_and_gateway_respects_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcpgw.cli.app import _load_dotenv

    env_file = tmp_path / ".env"
    env_file.write_text(
        'LANGFUSE_PUBLIC_KEY="pk-env-test"\n'
        'LANGFUSE_SECRET_KEY="sk-env-test"\n'
        'LANGFUSE_BASE_URL="https://us.cloud.langfuse.com/"\n'
        "EMPTY_VAR=\n",
        encoding="utf-8",
    )
    for var in ("LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY", "LANGFUSE_BASE_URL", "EMPTY_VAR"):
        monkeypatch.delenv(var, raising=False)

    _load_dotenv(env_file)
    assert os.environ["LANGFUSE_PUBLIC_KEY"] == "pk-env-test"
    assert os.environ["LANGFUSE_SECRET_KEY"] == "sk-env-test"
    assert os.environ["LANGFUSE_BASE_URL"] == "https://us.cloud.langfuse.com/"
    assert "EMPTY_VAR" not in os.environ

    db_path = tmp_path / "env_lf.db"
    cfg = GatewayConfig(
        mode="off",
        storage=StorageConfig(url=f"sqlite:///{db_path}"),
        observability=ObservabilityConfig(otel_enabled=False, langfuse_enabled=True),
    )
    gw = GatewayServer(cfg)
    try:
        assert gw.langfuse is not None
        assert gw.langfuse.host == "https://us.cloud.langfuse.com"
        assert gw.langfuse.public_key == "pk-env-test"
        assert gw.langfuse.secret_key == "sk-env-test"
        await gw.langfuse.close()
    finally:
        gw.evidence.close()
        gw.pins.close()
        gw.runs.close()
        gw.approvals.close()
