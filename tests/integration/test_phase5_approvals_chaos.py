"""Phase 5 integration & chaos tests: ask/approve retry, webhook, circuit breaker, health, chaos."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import types
from testfleet.benign.run import SANDBOX_DIR

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import EvidenceStore
from tests.harness import GatewayHarness

pytestmark = pytest.mark.integration


def _text(res: types.CallToolResult) -> str:
    return "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))


class _LoopbackWebhookServer:
    """Minimal asyncio loopback HTTP JSON webhook receiver for real socket tests."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.url: str = ""

    async def __aenter__(self) -> _LoopbackWebhookServer:
        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                m = re.search(rb"Content-Length:\s*(\d+)", head, re.IGNORECASE)
                length = int(m.group(1)) if m else 0
                body = await reader.readexactly(length) if length > 0 else b"{}"
                self.received.append(json.loads(body.decode("utf-8")))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()

        self._server = await asyncio.start_server(_handle, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        port = sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}/webhook"
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


async def test_ask_approve_webhook_and_single_use_retry_end_to_end(tmp_path: Path) -> None:
    """ask blocks, fires redacted webhook, CLI approve --scope call allows exact 1 retry."""
    out_file = SANDBOX_DIR / "phase5_approval_test.txt"
    out_file.unlink(missing_ok=True)
    db_path = tmp_path / "mcpgw.db"
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "tags": {"fs.write_*": ["destructive"]},
                "rules": [
                    {
                        "id": "ask-fs-write",
                        "match": {"group": "engineers", "tag": "destructive"},
                        "decision": "ask",
                    },
                    {
                        "id": "allow-fs",
                        "match": {"group": "engineers", "server": "fs"},
                        "decision": "allow",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    try:
        async with _LoopbackWebhookServer() as hook:
            cfg_path = tmp_path / "gateway.yaml"
            cfg_path.write_text(
                yaml.safe_dump(
                    {
                        "version": 1,
                        "mode": "enforce",
                        "storage": {"url": f"sqlite:///{db_path}"},
                        "policy_file": str(pol_path),
                        "approvals": {"ttl_s": 120, "webhook_url": hook.url},
                        "identities": [
                            {
                                "id": "local-dev",
                                "groups": ["engineers"],
                                "auth": {"type": "stdio_config"},
                            }
                        ],
                        "servers": [
                            {
                                "alias": "fs",
                                "transport": "stdio",
                                "command": sys.executable,
                                "args": ["-m", "testfleet.benign.run", "filesystem"],
                                "trust_tier": "high",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            async with GatewayHarness(cfg_path, transport="stdio") as gw:
                listed = {t.name for t in await gw.list_tools()}
                assert "fs__write_file" in listed

                secret_note = "content with sk-proj-1234567890abcdef123456"
                r1 = await gw.call_tool(
                    "fs__write_file",
                    {"path": str(out_file), "content": secret_note},
                )
                assert r1.is_error is True
                msg1 = _text(r1)
                assert "approval required" in msg1
                m = re.search(r"id=(apr_[a-f0-9]+)", msg1)
                assert m is not None
                apr_id = m.group(1)

                assert len(hook.received) == 1
                assert "1234567890abcdef123456" not in json.dumps(hook.received[0])
                assert hook.received[0]["mcpgw_approval"]["id"] == apr_id

                # CLI approve once (--scope call)
                assert (
                    cli_main(
                        ["approvals", "approve", apr_id, "--scope", "call", "--db", str(db_path)]
                    )
                    == 0
                )

                # Retry succeeds once!
                r2 = await gw.call_tool(
                    "fs__write_file",
                    {"path": str(out_file), "content": secret_note},
                )
                assert not r2.is_error
                assert out_file.is_file()

                # Second attempt requires a fresh approval (consumed one cannot replay).
                r3 = await gw.call_tool(
                    "fs__write_file",
                    {"path": str(out_file), "content": secret_note},
                )
                assert r3.is_error is True
                assert "approval required" in _text(r3)
                assert apr_id not in _text(r3)
    finally:
        out_file.unlink(missing_ok=True)

    ev = EvidenceStore(db_path)
    assert ev.verify_chain().ok
    ev.close()


async def test_circuit_breaker_flaky_and_health_removal_recovery(tmp_path: Path) -> None:
    """Flaky crashes/errors trip breaker; health check drops and restores tools."""
    db_path = tmp_path / "mcpgw.db"
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "rules": [
                    {"id": "allow-all", "match": {"group": "engineers"}, "decision": "allow"},
                ],
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "resilience": {
                    "failure_threshold": 3,
                    "failure_window_s": 30.0,
                    "recovery_timeout_s": 0.6,
                    "max_retries": 0,
                    "count_tool_errors": True,
                    "health_check_interval_s": 0.1,
                },
                "identities": [
                    {
                        "id": "local-dev",
                        "groups": ["engineers"],
                        "auth": {"type": "stdio_config"},
                    }
                ],
                "servers": [
                    {
                        "alias": "flaky",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [
                            "-m",
                            "testfleet.adversarial.flaky",
                            "--error-rate",
                            "1.0",
                            "--hang-rate",
                            "0.0",
                            "--seed",
                            "42",
                        ],
                        "trust_tier": "low",
                    },
                    {
                        "alias": "time",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.benign.run", "time"],
                        "trust_tier": "high",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        # 3 errors trip flaky circuit breaker -> open
        for _ in range(3):
            res = await gw.call_tool("flaky__ping", {})
            assert res.is_error is True

        # Wait briefly for health poll -> flaky removed from tools/list
        await asyncio.sleep(0.25)
        listed_open = {t.name for t in await gw.list_tools()}
        assert "flaky__ping" not in listed_open
        assert "time__get_current_time" in listed_open

        # Immediate call is rejected by open circuit breaker without hanging/hitting upstream
        fast_fail = await gw.call_tool("flaky__ping", {})
        assert fast_fail.is_error is True
        assert "circuit breaker is open" in _text(fast_fail)

        # Wait past recovery_timeout_s -> half_open restores visibility so probe can run
        await asyncio.sleep(0.55)
        listed_recover = {t.name for t in await gw.list_tools()}
        assert "flaky__ping" in listed_recover


async def test_chaos_200_concurrent_calls_20_percent_failure(tmp_path: Path) -> None:
    """Chaos: 200 concurrent calls with 20% upstream failures keep evidence intact."""
    db_path = tmp_path / "chaos.db"
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "rules": [
                    {"id": "allow-all", "match": {"group": "engineers"}, "decision": "allow"},
                ],
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "resilience": {
                    "failure_threshold": 500,
                    "max_retries": 0,
                    "count_tool_errors": True,
                },
                "identities": [
                    {
                        "id": "local-dev",
                        "groups": ["engineers"],
                        "auth": {"type": "stdio_config"},
                    }
                ],
                "servers": [
                    {
                        "alias": "flaky",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [
                            "-m",
                            "testfleet.adversarial.flaky",
                            "--error-rate",
                            "0.2",
                            "--hang-rate",
                            "0.0",
                            "--seed",
                            "42",
                        ],
                        "trust_tier": "medium",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        results = await asyncio.gather(
            *(
                gw.call_tool("flaky__ping", {}, meta={"mcpgw/run_id": f"chaos-{i % 10}"})
                for i in range(200)
            )
        )
        assert len(results) == 200
        err_count = sum(1 for r in results if r.is_error)
        ok_count = sum(1 for r in results if not r.is_error)
        assert err_count > 10 and ok_count > 100

        # Gateway stays responsive immediately after chaos burst.
        follow_up = await gw.call_tool("flaky__work", {"ms": 1})
        assert follow_up is not None

    ev = EvidenceStore(db_path)
    calls = [r for r in ev.tail(300) if r.kind == "call"]
    assert len(calls) == 201
    assert ev.verify_chain().ok is True
    ev.close()
