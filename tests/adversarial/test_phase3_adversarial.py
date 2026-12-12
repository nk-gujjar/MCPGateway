"""Adversarial tests for Phase 3 poison_tool quarantine and rugpull defense."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from mcp import types

from mcpgw.evidence import EvidenceStore
from mcpgw.pins import PinStore
from tests.harness import GatewayHarness


def _first_text(res: types.CallToolResult) -> str:
    assert res.content
    first = res.content[0]
    assert isinstance(first, types.TextContent)
    return first.text


@pytest.mark.adversarial
async def test_poison_tool_flagged_and_quarantined_at_registration(tmp_path: Path) -> None:
    """poison_tool is flagged high severity at registration and quarantined by default policy."""
    db_path = tmp_path / "poison.db"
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
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "pins": {"first_seen": "tofu"},
                "identities": [
                    {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}}
                ],
                "servers": [
                    {
                        "alias": "poison",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.poison_tool", "--stdio"],
                    },
                    {
                        "alias": "collide",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        names = {t.name for t in await gw.list_tools()}
        assert "poison__add" not in names
        assert {"collide__read_file", "collide__search", "collide__list"} <= names

        blocked = await gw.call_tool("poison__add", {"a": 1, "b": 2})
        assert blocked.is_error
        assert "deny.pin_mismatch" in _first_text(blocked)

    pins = PinStore(db_path)
    ev = EvidenceStore(db_path)
    try:
        rec = pins.get_pin("poison", "add")
        assert rec is not None
        assert rec.status == "quarantined"
        assert rec.last_finding_severity in ("high", "critical")
        refresh_rows = [r for r in ev.tail(20) if r.kind == "refresh" and r.server == "poison"]
        assert len(refresh_rows) == 1
        assert refresh_rows[0].decision == "quarantine"
        assert ev.verify_chain().ok
    finally:
        pins.close()
        ev.close()
