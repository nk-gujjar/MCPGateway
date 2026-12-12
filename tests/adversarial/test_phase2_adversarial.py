"""Adversarial tests for Phase 2 policy enforcement and evidence tampering (P2-A-01..P2-A-03)."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest
import yaml

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import EvidenceInput, EvidenceStore
from tests.harness import GatewayHarness


@pytest.mark.adversarial
async def test_p2_a_01_unregistered_or_unlisted_tool_denied_and_logged(tmp_path: Path) -> None:
    """P2-A-01: Crafted call to an unregistered tool name is denied and logged."""
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "rules": [
                    {"id": "allow-all", "match": {"any": True}, "decision": "allow"},
                ],
            }
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "evidence.db"
    cfg_path = tmp_path / "gateway.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "identities": [
                    {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}}
                ],
                "servers": [
                    {
                        "alias": "collide",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-m", "testfleet.adversarial.collide", "--stdio"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    async with GatewayHarness(cfg_path, transport="stdio") as gw:
        res = await gw.call_tool("collide__unregistered_secret_tool", {"secret": "CANARY-KEY-0001"})
        assert res.is_error

    store = EvidenceStore(db_path)
    try:
        rows = [r for r in store.tail(50) if r.kind == "call"]
        assert len(rows) == 1
        assert rows[0].decision == "deny"
        assert rows[0].reason == "deny.unknown_tool"
        assert rows[0].args_hash is not None
        assert store.verify_chain().ok
    finally:
        store.close()

    raw_dump = str(sqlite3.connect(str(db_path)).execute("SELECT * FROM evidence").fetchall())
    assert "CANARY-KEY-0001" not in raw_dump


@pytest.mark.adversarial
def test_p2_a_02_edited_evidence_row_reports_exact_seq(tmp_path: Path) -> None:
    """P2-A-02: Editing one row in the SQLite DB makes verify report that exact seq."""
    db_path = tmp_path / "tamper_edit.db"
    store = EvidenceStore(db_path)
    for i in range(5):
        store.append_sync(
            EvidenceInput(
                kind="call",
                identity="local-dev",
                server="fs",
                tool="read_file",
                decision="allow",
                reason="allow.rule",
                latency_ms=float(i + 1),
            )
        )
    assert store.verify_chain().ok
    store.close()

    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE evidence SET reason = 'allow.tampered' WHERE seq = 3")
    conn.commit()
    conn.close()

    verify_store = EvidenceStore(db_path)
    try:
        res = verify_store.verify_chain()
        assert not res.ok
        assert res.first_bad_seq == 3
        assert any(issue.seq == 3 and issue.kind == "hash_mismatch" for issue in res.issues)
    finally:
        verify_store.close()

    assert cli_main(["evidence", "verify", "--db", str(db_path)]) == 1


@pytest.mark.adversarial
def test_p2_a_03_delete_and_reorder_rows_detects_both(tmp_path: Path) -> None:
    """P2-A-03: Deleting one row and reordering two rows causes verify to detect both."""
    db_path = tmp_path / "tamper_del_reorder.db"
    store = EvidenceStore(db_path)
    for i in range(6):
        store.append_sync(
            EvidenceInput(
                kind="call",
                identity="local-dev",
                server="fs",
                tool=f"tool_{i}",
                decision="allow",
                reason="allow.rule",
            )
        )
    store.close()

    # Delete seq=2 AND swap seq=4 and seq=5.
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM evidence WHERE seq = 2")
    conn.execute("UPDATE evidence SET seq = 999 WHERE seq = 4")
    conn.execute("UPDATE evidence SET seq = 4 WHERE seq = 5")
    conn.execute("UPDATE evidence SET seq = 5 WHERE seq = 999")
    conn.commit()
    conn.close()

    verify_store = EvidenceStore(db_path)
    try:
        res = verify_store.verify_chain()
        assert not res.ok
        bad_seqs = {issue.seq for issue in res.issues}
        kinds = {issue.kind for issue in res.issues}
        # Deletion creates gap/link mismatch at seq 3; reordering breaks seq 4 & 5.
        assert 3 in bad_seqs
        assert 4 in bad_seqs
        assert 5 in bad_seqs
        assert "gap" in kinds
        assert "link_mismatch" in kinds
        assert "hash_mismatch" in kinds
    finally:
        verify_store.close()

    assert cli_main(["evidence", "verify", "--db", str(db_path)]) == 1
