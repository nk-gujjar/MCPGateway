"""Phase 6 integration tests: SIGKILL crash safety, signed checkpoints, and Langfuse HTTP."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from mcp import types
from testfleet.benign.run import SANDBOX_DIR

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import EvidenceStore, generate_ed25519_keypair, load_public_keyring
from tests.harness import GatewayHarness

pytestmark = pytest.mark.integration


class _LoopbackLangfuseServer:
    """Minimal asyncio loopback HTTP receiver for Langfuse `/api/public/ingestion`."""

    def __init__(self) -> None:
        self.batches: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.url: str = ""

    async def __aenter__(self) -> _LoopbackLangfuseServer:
        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                m = re.search(rb"Content-Length:\s*(\d+)", head, re.IGNORECASE)
                length = int(m.group(1)) if m else 0
                body = await reader.readexactly(length) if length > 0 else b"{}"
                self.batches.append(json.loads(body.decode("utf-8")))
                resp = json.dumps({"successes": [], "errors": []}).encode("utf-8")
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(resp)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + resp
                )
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        self._server = await asyncio.start_server(_handle, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        port = sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


def test_kill9_crash_safety_and_chain_recovery(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv = tmp_path / "keys" / "gw.key"
    pub = tmp_path / "keys" / "gw.pub"
    generate_ed25519_keypair(priv, pub)
    db_path = tmp_path / "crash.db"

    worker_code = """
import sys
import time
from pathlib import Path
from mcpgw.evidence import EvidenceInput, EvidenceStore, load_private_key

db_path = Path(sys.argv[1])
priv_path = Path(sys.argv[2])
ready_flag = Path(sys.argv[3])

store = EvidenceStore(db_path)
signer = load_private_key(priv_path)

for i in range(1, 5000):
    store.append_sync(
        EvidenceInput(
            kind="call",
            request_id=f"req-{i}",
            run_id="crash-run",
            identity="dev",
            server="fs",
            tool="read_file",
            args_hash=f"h-{i}",
            decision="allow",
            reason="allow.rule",
            mode="enforce",
        )
    )
    if i % 5 == 0:
        store.create_checkpoint_sync(signer)
    if i == 15:
        ready_flag.write_text("ready", encoding="utf-8")
    time.sleep(0.002)
"""
    ready_flag = tmp_path / "ready.flag"
    proc = subprocess.Popen(
        [sys.executable, "-c", worker_code, str(db_path), str(priv), str(ready_flag)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ready_flag.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready_flag.exists(), "Worker subprocess did not reach checkpoint state"
        time.sleep(0.05)
        proc.kill()  # Hard SIGKILL during continuous writes + checkpoints
    finally:
        proc.wait(timeout=5.0)

    store = EvidenceStore(db_path)
    try:
        res = store.verify_chain(public_keys=load_public_keyring([pub]))
        assert res.ok, f"Unexpected verification issues after SIGKILL: {res.issues}"
        assert res.checked_count >= 15
        assert res.checkpoint_count >= 3
        assert res.last_verified_checkpoint is not None
        assert res.last_verified_checkpoint.seq_to <= res.checked_count
    finally:
        store.close()

    assert cli_main(["evidence", "verify", "--db", str(db_path), "--pubkey", str(pub)]) == 0
    assert "Evidence chain OK" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_gateway_end_to_end_signed_checkpoints_and_langfuse_http(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv = tmp_path / "keys" / "gw.key"
    pub = tmp_path / "keys" / "gw.pub"
    key_id, _, _ = generate_ed25519_keypair(priv, pub)

    db_path = tmp_path / "gw_p6.db"
    policy_path = tmp_path / "policy.yaml"
    cfg_path = tmp_path / "gateway.yaml"
    canary_secret = "CANARY-E2E-SECRET-77"
    target_file = SANDBOX_DIR / "notes.txt"
    if not target_file.exists():
        pytest.skip("Sandboxed filesystem fixture notes.txt not available")

    policy_path.write_text(
        """
version: 1
defaults:
  decision: deny
rules:
  - id: allow-fs-read
    match: { server: "fs", tool: "*" }
    decision: allow
""",
        encoding="utf-8",
    )

    async with _LoopbackLangfuseServer() as lf_srv:
        cfg_data = {
            "version": 1,
            "mode": "enforce",
            "storage": {"url": f"sqlite:///{db_path}"},
            "policy_file": str(policy_path),
            "evidence": {
                "checkpoint_every_n": 2,
                "checkpoint_interval_s": 30.0,
                "signing_key_path": str(priv),
            },
            "observability": {
                "otel_enabled": True,
                "service_name": "mcpgw-e2e",
                "langfuse_enabled": True,
                "langfuse_host": lf_srv.url,
                "langfuse_public_key_env": "TEST_LF_PK",
                "langfuse_secret_key_env": "TEST_LF_SK",
                "batch_size": 1,
            },
            "identities": [{"id": "dev", "auth": {"type": "stdio_config"}}],
            "servers": [
                {
                    "alias": "fs",
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": ["-m", "testfleet.benign.run", "filesystem"],
                    "trust_tier": "medium",
                }
            ],
        }
        cfg_path.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")

        env = dict(os.environ)
        env["TEST_LF_PK"] = "pk-test-e2e"
        env["TEST_LF_SK"] = "sk-test-e2e"

        async with GatewayHarness(cfg_path, transport="stdio", env=env) as gw:
            assert gw.session is not None
            tools = {t.name for t in await gw.list_tools()}
            read_tool = "fs__read_text_file" if "fs__read_text_file" in tools else "fs__read_file"
            meta = cast(types.RequestParamsMeta, {"mcpgw/run_id": "phase6-e2e-run"})
            # 1. Valid allowed tool call.
            res1 = await gw.session.call_tool(
                read_tool,
                arguments={"path": str(target_file)},
                meta=meta,
            )
            assert not res1.is_error

            # 2. Unknown tool with canary secret argument -> blocked, recorded, scrubbed.
            res2 = await gw.session.call_tool(
                "fs__nonexistent",
                arguments={"token": canary_secret},
                meta=meta,
            )
            assert res2.is_error

    # Verify DB offline with ONLY pubkey after shutdown checkpoint completes.
    assert cli_main(["evidence", "verify", "--db", str(db_path), "--pubkey", str(pub)]) == 0
    out = capsys.readouterr().out
    assert key_id in out

    # Confirm Langfuse OTLP received correlated trace/spans with zero canary leakage.
    assert len(lf_srv.batches) >= 2
    all_payload = json.dumps(lf_srv.batches)
    assert canary_secret not in all_payload
    otlp_spans = [
        sp
        for batch in lf_srv.batches
        for rs_item in batch["resourceSpans"]
        for sc in rs_item["scopeSpans"]
        for sp in sc["spans"]
    ]
    trace_ids = {sp["traceId"] for sp in otlp_spans}
    assert len(trace_ids) == 1
