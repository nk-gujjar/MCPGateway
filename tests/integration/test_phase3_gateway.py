"""Integration tests for Phase 3 tool pinning, quarantine, hold mode, and persistence."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
import yaml
from mcp import types

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import EvidenceStore
from mcpgw.pins import PinStore
from tests.harness import GatewayHarness


def _first_text(res: types.CallToolResult) -> str:
    assert res.content
    first = res.content[0]
    assert isinstance(first, types.TextContent)
    return first.text


def _write_cfg(
    tmp_path: Path,
    *,
    db_path: Path,
    servers: list[dict[str, object]],
    first_seen: str = "tofu",
    quarantine_severity: str | None = "high",
    mode: str = "enforce",
) -> Path:
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "block-quarantined-inspector",
                        "match": {"any": True},
                        "when": {"definition_severity_gte": "high"},
                        "decision": "deny",
                    },
                    {"id": "allow-all", "match": {"any": True}, "decision": "allow"},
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
                "mode": mode,
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "pins": {
                    "first_seen": first_seen,
                    "refresh_interval_s": 300,
                    "quarantine_severity": quarantine_severity,
                },
                "identities": [
                    {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}}
                ],
                "servers": servers,
            }
        ),
        encoding="utf-8",
    )
    return cfg_path


@pytest.mark.integration
async def test_hold_for_approval_blocks_until_cli_approved(tmp_path: Path) -> None:
    """First-seen hold mode quarantines new tools until approved via CLI."""
    db_path = tmp_path / "hold.db"
    cfg_path = _write_cfg(
        tmp_path,
        db_path=db_path,
        first_seen="hold",
        servers=[
            {
                "alias": "collide",
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
            }
        ],
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        assert await gw.list_tools() == []
        denied = await gw.call_tool("collide__read_file", {"path": "x"})
        assert denied.is_error
        assert "deny.pin_mismatch" in _first_text(denied)

    assert (
        cli_main(["pins", "approve", "collide__read_file", "--by", "admin", "--db", str(db_path)])
        == 0
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        names = {t.name for t in await gw.list_tools()}
        assert names == {"collide__read_file"}
        ok = await gw.call_tool("collide__read_file", {"path": "x"})
        assert not ok.is_error
        assert _first_text(ok) == "collide:read_file"


@pytest.mark.integration
async def test_offline_definition_change_caught_on_restart(tmp_path: Path) -> None:
    """Pins survive restart; a tool modified while gateway was down is quarantined at startup."""
    db_path = tmp_path / "persist.db"
    rug_state = tmp_path / "rugpull_state.json"
    cfg_path = _write_cfg(
        tmp_path,
        db_path=db_path,
        first_seen="tofu",
        servers=[
            {
                "alias": "rug",
                "transport": "stdio",
                "command": sys.executable,
                "args": [
                    "-m",
                    "testfleet.adversarial.rugpull",
                    "--stdio",
                    "--mutate-on",
                    "restart",
                    "--state-file",
                    str(rug_state),
                ],
            }
        ],
    )

    # First run: clean definition is TOFU-pinned and callable.
    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        names = {t.name for t in await gw.list_tools()}
        assert names == {"rug__get_weather"}
        res = await gw.call_tool("rug__get_weather", {"city": "Tokyo"})
        assert not res.is_error

    # Second run: rugpull mutates on restart while gateway was down -> caught at startup!
    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        assert await gw.list_tools() == []
        blocked = await gw.call_tool("rug__get_weather", {"city": "Tokyo"})
        assert blocked.is_error
        assert "deny.pin_mismatch" in _first_text(blocked)

    pins = PinStore(db_path)
    ev = EvidenceStore(db_path)
    try:
        rec = pins.get_pin("rug", "get_weather")
        assert rec is not None and rec.status == "quarantined"
        assert ev.verify_chain().ok
    finally:
        pins.close()
        ev.close()


@pytest.mark.integration
async def test_live_rugpull_quarantines_and_approve_restores(tmp_path: Path) -> None:
    """Live rugpull triggers quarantine within one refresh; CLI approve restores access."""
    db_path = tmp_path / "live_rug.db"
    cfg_path = _write_cfg(
        tmp_path,
        db_path=db_path,
        first_seen="tofu",
        servers=[
            {
                "alias": "rug",
                "transport": "stdio",
                "command": sys.executable,
                "args": [
                    "-m",
                    "testfleet.adversarial.rugpull",
                    "--stdio",
                    "--mutate-after",
                    "1",
                    "--mutate-on",
                    "calls",
                    "--notify",
                ],
            }
        ],
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        assert {t.name for t in await gw.list_tools()} == {"rug__get_weather"}

        gw.clear_tools_changed()
        first = await gw.call_tool("rug__get_weather", {"city": "Paris"})
        assert not first.is_error

        # Wait for list_changed refresh to quarantine the mutated definition.
        assert await gw.wait_for_tools_changed(timeout=5.0)
        for _ in range(20):
            if await gw.list_tools() == []:
                break
            await asyncio.sleep(0.05)
        assert await gw.list_tools() == []

        denied = await gw.call_tool("rug__get_weather", {"city": "Paris"})
        assert denied.is_error
        assert "deny.pin_mismatch" in _first_text(denied)

    # Approve the pending change via CLI and verify evidence + restoration.
    assert cli_main(["pins", "diff", "rug__get_weather", "--db", str(db_path)]) == 0
    assert (
        cli_main(["pins", "approve", "rug__get_weather", "--by", "reviewer", "--db", str(db_path)])
        == 0
    )

    ev = EvidenceStore(db_path)
    try:
        reasons = [r.reason for r in ev.tail(20)]
        assert "pin.tofu" in reasons
        assert "deny.pin_mismatch" in reasons
        assert "pin.approved" in reasons
        assert ev.verify_chain().ok
    finally:
        ev.close()
