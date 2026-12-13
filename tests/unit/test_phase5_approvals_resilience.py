"""Phase 5 unit tests: approvals, webhooks, budgets, loops, circuit breakers, and failure modes."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp import types

from mcpgw.approvals import ApprovalStore, WebhookNotifier, redact_args_preview
from mcpgw.cli.app import main as cli_main
from mcpgw.edge.errors import UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.gateway import GatewayServer
from mcpgw.edge.resilience import CircuitBreaker
from mcpgw.identity import build_run_context
from mcpgw.policy import Counters, Operation, consume_limits, evaluate_fast, parse_policy_text
from mcpgw.registry.config import (
    ApprovalsConfig,
    FailureModesConfig,
    GatewayConfig,
    IdentityConfig,
    ResilienceConfig,
    RunsConfig,
    ServerConfig,
    StdioAuthConfig,
    StorageConfig,
)
from mcpgw.registry.namespacing import ToolCatalog


def test_redact_args_preview_scrubs_keys_and_secret_patterns() -> None:
    preview = redact_args_preview(
        {
            "api_key": "supersecret123",
            "password": "my-password-value",
            "body": "Authorization: Bearer tok_1234567890abcdef and sk-proj-1234567890abcdef1234",
            "note": "keep benign summary",
        }
    )
    assert "supersecret123" not in preview
    assert "my-password-value" not in preview
    assert "tok_1234567890abcdef" not in preview
    assert "1234567890abcdef1234" not in preview
    assert "[REDACTED]" in preview
    assert "keep benign summary" in preview


def test_approval_store_scopes_consume_deny_and_expiry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "apr.db"
    store = ApprovalStore(db_path, default_ttl_s=60.0)
    t0 = time.time()
    try:
        # 1. Single-call scope (`call`): blocked -> approved -> passes once -> replay blocked.
        st1, rec1 = store.check_or_create_sync(
            identity="dev",
            run_id="r1",
            server="fs",
            tool="delete_file",
            args_hash="h_a",
            args_preview='{"path":"a.txt"}',
            labels=None,
            rule_id="ask-del",
            now=t0,
        )
        assert st1 == "pending_created"
        # Retry while still pending reuses the same approval id.
        st1_dup, rec1_dup = store.check_or_create_sync(
            identity="dev",
            run_id="r1",
            server="fs",
            tool="delete_file",
            args_hash="h_a",
            args_preview='{"path":"a.txt"}',
            labels=None,
            rule_id="ask-del",
            now=t0 + 1,
        )
        assert st1_dup == "pending_existing"
        assert rec1_dup.id == rec1.id

        # CLI list + approve --scope call
        assert cli_main(["approvals", "list", "--db", str(db_path)]) == 0
        assert rec1.id in capsys.readouterr().out
        assert (
            cli_main(["approvals", "approve", rec1.id, "--scope", "call", "--db", str(db_path)])
            == 0
        )
        assert "approved" in capsys.readouterr().out

        # Retry succeeds once and consumes the approval.
        st_go, rec_go = store.check_or_create_sync(
            identity="dev",
            run_id="r1",
            server="fs",
            tool="delete_file",
            args_hash="h_a",
            args_preview=None,
            labels=None,
            rule_id="ask-del",
            now=t0 + 2,
        )
        assert st_go == "approved"
        assert rec_go.status == "consumed"

        # Consumed approval cannot be replayed.
        st_replay, rec_replay = store.check_or_create_sync(
            identity="dev",
            run_id="r1",
            server="fs",
            tool="delete_file",
            args_hash="h_a",
            args_preview=None,
            labels=None,
            rule_id="ask-del",
            now=t0 + 3,
        )
        assert st_replay == "pending_created"
        assert rec_replay.id != rec1.id

        # 2. Explicit CLI deny stays denied across retries for same call.
        assert cli_main(["approvals", "deny", rec_replay.id, "--db", str(db_path)]) == 0
        assert "denied" in capsys.readouterr().out
        st_denied, _ = store.check_or_create_sync(
            identity="dev",
            run_id="r1",
            server="fs",
            tool="delete_file",
            args_hash="h_a",
            args_preview=None,
            labels=None,
            rule_id="ask-del",
            now=t0 + 4,
        )
        assert st_denied == "denied"

        # 3. `run` scope covers other args in same run_id, NOT other run_ids.
        _, rec_run = store.check_or_create_sync(
            identity="dev",
            run_id="run-X",
            server="fs",
            tool="write_file",
            args_hash="h1",
            args_preview=None,
            labels=None,
            rule_id="ask-write",
            now=t0,
        )
        store.approve(rec_run.id, scope="run", actor="alice", now=t0 + 1)
        st_same_run, _ = store.check_or_create_sync(
            identity="dev",
            run_id="run-X",
            server="fs",
            tool="write_file",
            args_hash="h_different_args",
            args_preview=None,
            labels=None,
            rule_id="ask-write",
            now=t0 + 2,
        )
        assert st_same_run == "approved"

        st_other_run, _ = store.check_or_create_sync(
            identity="dev",
            run_id="run-Y",
            server="fs",
            tool="write_file",
            args_hash="h_different_args",
            args_preview=None,
            labels=None,
            rule_id="ask-write",
            now=t0 + 2,
        )
        assert st_other_run == "pending_created"

        # 4. `window` scope and expiry behavior.
        _, rec_win = store.check_or_create_sync(
            identity="dev",
            run_id="run-W",
            server="git",
            tool="git_status",
            args_hash="hw",
            args_preview=None,
            labels=None,
            rule_id="ask-git",
            ttl_s=10.0,
            now=t0,
        )
        store.approve(rec_win.id, scope="window", ttl_s=10.0, now=t0 + 1)
        st_win_ok, _ = store.check_or_create_sync(
            identity="dev",
            run_id="run-Z",
            server="git",
            tool="git_status",
            args_hash="hw2",
            args_preview=None,
            labels=None,
            rule_id="ask-git",
            now=t0 + 5,
        )
        assert st_win_ok == "approved"
        st_win_exp, _ = store.check_or_create_sync(
            identity="dev",
            run_id="run-Z",
            server="git",
            tool="git_status",
            args_hash="hw2",
            args_preview=None,
            labels=None,
            rule_id="ask-git",
            now=t0 + 20,
        )
        assert st_win_exp == "pending_created"
    finally:
        store.close()


async def test_webhook_notifier_retries_and_redacts(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "wh.db")
    try:
        _, rec = store.check_or_create_sync(
            identity="ci",
            run_id="r1",
            server="sink",
            tool="send_email",
            args_hash="abcd",
            args_preview=redact_args_preview({"secret": "real-secret-999", "to": "x@y.z"}),
            labels=("private",),
            rule_id="ask-sink",
        )
    finally:
        store.close()

    attempts: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        attempts.append(payload)
        if len(attempts) < 2:
            return httpx.Response(503, text="retry")
        return httpx.Response(200, text="ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        notifier = WebhookNotifier(
            "https://hooks.example.test/services/123",
            max_retries=2,
            backoff_s=0.001,
            client=client,
        )
        ok = await notifier.notify(rec)
        assert ok is True
        assert len(attempts) == 2
        dumped = json.dumps(attempts[1])
        assert "real-secret-999" not in dumped
        assert rec.id in dumped
        assert "blocks" in attempts[1]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(500, text="fail"))
    ) as fail_client:
        fail_notifier = WebhookNotifier(
            "https://hooks.example.test/services/123",
            max_retries=1,
            backoff_s=0.001,
            client=fail_client,
        )
        assert await fail_notifier.notify(rec) is False


def test_budgets_and_loop_detection_boundaries() -> None:
    policy = parse_policy_text(
        """
version: 1
rules:
  - id: allow-all
    match: { group: engineers }
    decision: allow
limits:
  - id: run-budget
    match: { group: engineers }
    calls_per_run: 3
  - id: tool-budget
    match: { group: engineers, server: fs }
    calls_per_tool: 2
  - id: loop-guard
    match: { group: engineers }
    loop_window_s: 10.0
    loop_threshold: 2
"""
    )
    ctx = build_run_context(
        "dev", groups=frozenset({"engineers"}), run_id="r-budget", binding="weak"
    )

    # 1. Per-tool budget boundary N-1, N, N+1 (N=2)
    counters = Counters()
    for idx in range(2):
        # Change args_hash on 2nd call so loop guard (threshold=2) doesn't overlap yet
        cur_op = Operation("tools/call", "fs", "read_file", args_hash=f"h{idx}")
        dec = evaluate_fast(policy, ctx, cur_op, counters, now=100.0)
        assert dec.verdict == "allow"
        counters = consume_limits(policy, ctx, cur_op, counters, now=100.0)
    # 3rd call (N+1) to fs.read_file hits calls_per_tool=2 -> deny.budget
    dec_tool_over = evaluate_fast(
        policy,
        ctx,
        Operation("tools/call", "fs", "read_file", args_hash="h9"),
        counters,
        now=100.0,
    )
    assert dec_tool_over.verdict == "deny"
    assert dec_tool_over.reason == "deny.budget"

    # 2. Next call to a DIFFERENT server still fits run_budget (2 used -> 3rd allowed -> 4th denied)
    op_time = Operation("tools/call", "time", "get_current_time", args_hash="t1")
    assert evaluate_fast(policy, ctx, op_time, counters, now=100.0).verdict == "allow"
    counters = consume_limits(policy, ctx, op_time, counters, now=100.0)
    dec_run_over = evaluate_fast(policy, ctx, op_time, counters, now=100.0)
    assert dec_run_over.verdict == "deny"
    assert dec_run_over.reason == "deny.budget"

    # 3. Loop detection boundary N-1, N, N+1 and varied args / expired window
    loop_pol = parse_policy_text(
        """
version: 1
rules:
  - id: allow-all
    match: { any: true }
    decision: allow
limits:
  - id: loop-only
    match: { any: true }
    loop_window_s: 10.0
    loop_threshold: 3
"""
    )
    lc = Counters()
    same_op = Operation("tools/call", "time", "get_current_time", args_hash="same")
    for i in range(3):  # N-1 and N pass
        assert evaluate_fast(loop_pol, ctx, same_op, lc, now=100.0 + i).verdict == "allow"
        lc = consume_limits(loop_pol, ctx, same_op, lc, now=100.0 + i)
    # N+1 within window triggers deny.loop
    assert evaluate_fast(loop_pol, ctx, same_op, lc, now=105.0).reason == "deny.loop"
    # Varied args_hash is allowed
    assert (
        evaluate_fast(
            loop_pol,
            ctx,
            Operation("tools/call", "time", "get_current_time", args_hash="other"),
            lc,
            now=105.0,
        ).verdict
        == "allow"
    )
    # Once loop window advances past 10s from all prior calls, identical call succeeds again
    assert evaluate_fast(loop_pol, ctx, same_op, lc, now=115.0).verdict == "allow"


def test_circuit_breaker_state_transitions() -> None:
    now = [100.0]
    cb = CircuitBreaker(
        failure_threshold=3,
        failure_window_s=10.0,
        recovery_timeout_s=5.0,
        clock=lambda: now[0],
    )
    assert cb.state == "closed"
    assert cb.before_call() == (True, "closed")
    assert cb.record_failure() is False
    assert cb.record_failure() is False
    assert cb.record_failure() is True  # closed -> open on 3rd failure
    assert cb.is_open is True
    assert cb.before_call() == (False, "open")

    # After recovery timeout, open -> half_open with single concurrent probe allowed
    now[0] = 106.0
    assert cb.is_open is False
    assert cb.before_call() == (True, "half_open")
    assert cb.before_call() == (False, "half_open")  # second concurrent probe blocked

    # Failed probe sends half_open -> open
    assert cb.record_failure() is True
    assert cb.is_open is True

    # Next timeout + succeeding probe closes circuit
    now[0] = 112.0
    assert cb.before_call() == (True, "half_open")
    assert cb.record_success() is True
    assert cb.is_open is False


async def test_gateway_in_process_idempotent_retry_and_fault_injection(tmp_path: Path) -> None:
    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text(
        """
version: 1
tags:
  "idem.*": [idempotent]
rules:
  - id: allow-eng
    match: { group: engineers }
    decision: allow
""",
        encoding="utf-8",
    )
    cfg = GatewayConfig(
        mode="enforce",
        storage=StorageConfig(url=f"sqlite:///{tmp_path / 'res.db'}"),
        policy_file=str(pol_path),
        runs=RunsConfig(idle_window_s=60.0),
        approvals=ApprovalsConfig(ttl_s=60.0),
        failure_modes=FailureModesConfig(high="closed", medium="closed", low="open"),
        resilience=ResilienceConfig(
            failure_threshold=2,
            failure_window_s=30.0,
            recovery_timeout_s=5.0,
            max_retries=2,
            retry_backoff_s=0.001,
        ),
        identities=[
            IdentityConfig(
                id="dev", groups=["engineers"], auth=StdioAuthConfig(type="stdio_config")
            )
        ],
        servers=[
            ServerConfig(alias="idem", transport="stdio", command="echo", trust_tier="high"),
            ServerConfig(alias="mut", transport="stdio", command="echo", trust_tier="low"),
        ],
    )
    gw = GatewayServer(cfg)

    calls_seen = {"idem": 0, "mut": 0}

    class _IdemUp:
        timeout_s = 5.0

        async def call_tool(
            self, name: str, args: dict[str, Any], *, meta: Any, timeout: float
        ) -> types.CallToolResult:
            calls_seen["idem"] += 1
            if calls_seen["idem"] == 1:
                raise UpstreamTimeout("transient timeout")
            return types.CallToolResult(content=[types.TextContent(type="text", text="ok-retried")])

    class _MutUp:
        timeout_s = 5.0

        async def call_tool(
            self, name: str, args: dict[str, Any], *, meta: Any, timeout: float
        ) -> types.CallToolResult:
            calls_seen["mut"] += 1
            raise UpstreamUnavailable("down")

    gw.registry._upstreams["idem"] = _IdemUp()  # type: ignore[assignment]
    gw.registry._upstreams["mut"] = _MutUp()  # type: ignore[assignment]
    gw.registry._catalog = ToolCatalog(
        tools=(),
        reverse_map={"idem__read": ("idem", "read"), "mut__write": ("mut", "write")},
    )

    class _Ctx:
        request_id = "req-1"
        session = None
        meta = None
        request = None

    # Idempotent tool retries transient failure and succeeds
    res_idem = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="idem__read", arguments={}),
    )
    assert res_idem.is_error is False
    assert calls_seen["idem"] == 2

    # Non-idempotent tool NEVER retries, and trips breaker after failure_threshold=2
    r_m1 = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="mut__write", arguments={}),
    )
    assert r_m1.is_error is True
    assert calls_seen["mut"] == 1
    r_m2 = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="mut__write", arguments={}),
    )
    assert r_m2.is_error is True
    assert calls_seen["mut"] == 2
    assert gw.get_breaker("mut").is_open is True
    # 3rd call fast-fails without touching upstream
    r_m3 = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="mut__write", arguments={}),
    )
    assert "circuit breaker is open" in r_m3.content[0].text  # type: ignore[union-attr]
    assert calls_seen["mut"] == 2

    # Fault-inject EvidenceStore failure: low opens & buffers, high fails closed!
    gw.get_breaker("mut").record_success()

    async def _working_ok(*args: Any, **kwargs: Any) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    gw.registry._upstreams["mut"].call_tool = _working_ok  # type: ignore[method-assign]
    real_append = gw.evidence.append

    async def _broken_append(entry: Any) -> Any:
        raise sqlite3.OperationalError("evidence disk full")

    gw.evidence.append = _broken_append  # type: ignore[method-assign]
    low_ev_fail = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="mut__write", arguments={}),
    )
    assert low_ev_fail.is_error is False
    assert gw.evidence_buffer_size == 1

    # High tier fails closed when evidence DB fails ping/append
    def _broken_ping() -> None:
        raise sqlite3.OperationalError("evidence db unreachable")

    gw.evidence.ping = _broken_ping  # type: ignore[method-assign]
    high_ev_fail = await gw._on_call_tool(
        _Ctx(),  # type: ignore[arg-type]
        types.CallToolRequestParams(name="idem__read", arguments={}),
    )
    assert high_ev_fail.is_error is True
    assert "error.failclosed" in high_ev_fail.content[0].text  # type: ignore[union-attr]

    # Recover EvidenceStore -> buffer drains on next write
    gw.evidence.append = real_append  # type: ignore[method-assign]
    gw.evidence.ping = lambda: None  # type: ignore[method-assign]
    assert not (
        await gw._on_call_tool(
            _Ctx(),  # type: ignore[arg-type]
            types.CallToolRequestParams(name="mut__write", arguments={}),
        )
    ).is_error
    assert gw.evidence_buffer_size == 0

    gw.evidence.close()
    gw.pins.close()
    gw.runs.close()
    gw.approvals.close()
