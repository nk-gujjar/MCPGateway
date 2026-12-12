"""Unit and Hypothesis property tests for Phase 2 identity, policy, and evidence."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Literal, cast

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import (
    EvidenceInput,
    EvidenceStore,
    canonical_json,
    compute_record_hash,
    hash_arguments,
)
from mcpgw.identity import (
    Authenticator,
    RunContext,
    build_run_context,
    generate_api_key,
    verify_api_key_token,
)
from mcpgw.policy import (
    Bucket,
    Counters,
    LimitRule,
    Operation,
    Policy,
    PolicyError,
    PolicyMatch,
    PolicyRule,
    bucket_take,
    consume_limits,
    evaluate_fast,
    parse_policy_text,
    resolve_tags,
)
from mcpgw.registry.config import ApiKeyAuthConfig, IdentityConfig, StdioAuthConfig


def _ctx(identity: str = "alice", groups: tuple[str, ...] = ("engineers",)) -> RunContext:
    return build_run_context(identity, groups=frozenset(groups), request_id="r1", trace_id="t1")


@pytest.mark.parametrize(
    "match,ctx,op,expected",
    [
        (
            PolicyMatch(group="engineers"),
            _ctx(groups=("engineers",)),
            Operation("tools/call", "fs", "read_file"),
            True,
        ),
        (
            PolicyMatch(group="admins"),
            _ctx(groups=("engineers",)),
            Operation("tools/call", "fs", "read_file"),
            False,
        ),
        (PolicyMatch(server="fs*"), _ctx(), Operation("tools/call", "fs-prod", "read_file"), True),
        (PolicyMatch(tool="read_*"), _ctx(), Operation("tools/call", "fs", "read_file"), True),
        (PolicyMatch(tool="read_*"), _ctx(), Operation("tools/call", "fs", "write_file"), False),
        (
            PolicyMatch(tag="egress"),
            _ctx(),
            Operation("tools/call", "sink", "send_email", tags=frozenset({"egress"})),
            True,
        ),
        (
            PolicyMatch(trust_tier="high"),
            _ctx(),
            Operation("tools/call", "fs", "read_file", trust_tier="high"),
            True,
        ),
        (
            PolicyMatch(trust_tier="high"),
            _ctx(),
            Operation("tools/call", "web", "fetch", trust_tier="low"),
            False,
        ),
        (PolicyMatch(any=True), _ctx(groups=()), Operation("tools/call", "x", "y"), True),
        (
            PolicyMatch(group="engineers", server="fs", tool="read_*"),
            _ctx(),
            Operation("tools/call", "fs", "read_file"),
            True,
        ),
    ],
)
def test_p2_u_01_rule_matching_table(
    match: PolicyMatch,
    ctx: RunContext,
    op: Operation,
    expected: bool,
) -> None:
    """P2-U-01: Rule matching supports group, server, tool glob, tag, trust_tier, and any."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(PolicyRule(id="r1", match=match, decision="allow"),),
    )
    decision = evaluate_fast(policy, ctx, op)
    assert (decision.verdict == "allow") is expected


def test_p2_u_02_first_match_wins() -> None:
    """P2-U-02: First matching rule wins; later conflicting rule is ignored."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(
            PolicyRule(
                id="deny-first", match=PolicyMatch(server="fs", tool="write_*"), decision="deny"
            ),
            PolicyRule(id="allow-later", match=PolicyMatch(server="fs"), decision="allow"),
        ),
    )
    dec = evaluate_fast(policy, _ctx(), Operation("tools/call", "fs", "write_file"))
    assert dec.verdict == "deny"
    assert dec.reason == "deny.rule"
    assert dec.rule_id == "deny-first"


def test_p2_u_03_no_match_default_deny_and_ask_enforced_as_deny() -> None:
    """P2-U-03: Unmatched ops return deny.default; ask is enforced as deny in Phase 2."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(PolicyRule(id="ask-delete", match=PolicyMatch(tool="delete_*"), decision="ask"),),
    )
    unmatched = evaluate_fast(policy, _ctx(), Operation("tools/call", "unknown", "mystery"))
    assert unmatched.verdict == "deny"
    assert unmatched.reason == "deny.default"
    assert unmatched.rule_id is None

    asked = evaluate_fast(policy, _ctx(), Operation("tools/call", "fs", "delete_file"))
    assert asked.verdict == "deny"
    assert asked.reason == "ask.rule"
    assert asked.rule_id == "ask-delete"
    assert asked.ask_not_implemented is True


@pytest.mark.parametrize(
    "mode,expected_verdict,expected_reason,expected_would_deny",
    [
        ("enforce", "deny", "deny.rule", False),
        ("audit", "allow", "allow.audit", True),
        ("off", "allow", "allow.off", False),
    ],
)
def test_p2_u_04_modes_enforce_audit_off(
    mode: Literal["off", "audit", "enforce"],
    expected_verdict: str,
    expected_reason: str,
    expected_would_deny: bool,
) -> None:
    """P2-U-04: Enforce blocks, audit allows with would_deny, off skips policy."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(PolicyRule(id="deny-x", match=PolicyMatch(any=True), decision="deny"),),
    )
    dec = evaluate_fast(policy, _ctx(), Operation("tools/call", "fs", "write_file"), mode=mode)
    assert dec.verdict == expected_verdict
    assert dec.reason == expected_reason
    assert dec.would_deny is expected_would_deny


def test_p2_u_05_bucket_take_boundaries_and_refill() -> None:
    """P2-U-05: Token bucket checks N-1, N, N+1 and refills smoothly over time."""
    burst = 5
    rate = 1.0  # 1 token/sec
    state = Bucket(tokens=float(burst), last_ts=100.0)

    for _ in range(burst - 1):
        state, ok = bucket_take(state, now=100.0, rate_per_s=rate, burst=burst)
        assert ok is True
    assert state.tokens == 1.0

    # N-th token succeeds and hits 0
    state, ok = bucket_take(state, now=100.0, rate_per_s=rate, burst=burst)
    assert ok is True
    assert state.tokens == 0.0

    # (N+1)-th token at same timestamp fails
    state, ok = bucket_take(state, now=100.0, rate_per_s=rate, burst=burst)
    assert ok is False

    # After 1.0s refill, 1 token is available again
    state, ok = bucket_take(state, now=101.0, rate_per_s=rate, burst=burst)
    assert ok is True
    assert state.tokens == 0.0

    # Zero burst always denies
    _, zero_ok = bucket_take(Bucket(tokens=1.0, last_ts=0.0), now=1.0, rate_per_s=1.0, burst=0)
    assert zero_ok is False


def test_rate_limit_enforced_by_evaluate_fast_and_consume_limits() -> None:
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(PolicyRule(id="allow-all", match=PolicyMatch(any=True), decision="allow"),),
        limits=(LimitRule(id="lim", match=PolicyMatch(group="agents"), calls_per_minute=2),),
    )
    ctx = _ctx(identity="bot", groups=("agents",))
    op = Operation("tools/call", "time", "get_current_time")
    counters = Counters()

    for _ in range(2):
        dec = evaluate_fast(policy, ctx, op, counters, now=10.0)
        assert dec.verdict == "allow"
        counters = consume_limits(policy, ctx, op, counters, now=10.0)

    limited = evaluate_fast(policy, ctx, op, counters, now=10.0)
    assert limited.verdict == "deny"
    assert limited.reason == "deny.rate_limit"

    audit_limited = evaluate_fast(policy, ctx, op, counters, mode="audit", now=10.0)
    assert audit_limited.verdict == "allow"
    assert audit_limited.would_deny is True


def test_p2_u_06_canonical_json_stability_and_hash_sensitivity() -> None:
    """P2-U-06: Canonical JSON is invariant under key ordering and sensitive to field edits."""
    a = {"b": 2, "a": {"z": 1, "m": [1, 2]}}
    b = {"a": {"m": [1, 2], "z": 1}, "b": 2}
    assert canonical_json(a) == canonical_json(b)
    assert hash_arguments(a) == hash_arguments(b)

    prev = "0" * 64
    h1 = compute_record_hash(prev, {"seq": 1, "tool": "read_file", "decision": "allow"})
    h2 = compute_record_hash(prev, {"seq": 1, "tool": "read_file", "decision": "deny"})
    assert h1 != h2


def test_policy_yaml_loader_line_numbers_and_tags() -> None:
    policy = parse_policy_text(
        """
version: 1
defaults: { decision: deny }
tags:
  "fs.write_*": [write]
rules:
  - id: r1
    match: { server: fs, tag: write }
    decision: deny
"""
    )
    assert resolve_tags(policy, "fs", "write_file") == frozenset({"write"})
    assert len(policy.policy_version) == 12

    with pytest.raises(PolicyError, match=r"line \d+"):
        parse_policy_text(
            "version: 1\nrules:\n  - id: bad\n    match: { server: fs }\n    decision: bogus\n",
            source_name="bad.yaml",
        )


def test_identity_api_keys_and_phase2_cli_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key, key_hash = generate_api_key("ci_agent")
    assert key.startswith("mcpgw_ci_agent_")
    assert key_hash.startswith("sha256:")

    auth = Authenticator(
        [
            IdentityConfig(
                id="ci_agent",
                groups=["agents"],
                auth=ApiKeyAuthConfig(type="api_key", key_hash=key_hash),
            )
        ]
    )
    assert auth.authenticate_bearer(f"Bearer {key}") is not None
    assert auth.authenticate_bearer("Bearer wrong_format") is None
    assert auth.authenticate_bearer(f"Bearer mcpgw_ci_agent_{'0' * 48}") is None
    assert verify_api_key_token(key, "ci_agent", key_hash.split(":", 1)[1]) is True

    stdio_auth = Authenticator(
        [
            IdentityConfig(
                id="local-dev", groups=["engineers"], auth=StdioAuthConfig(type="stdio_config")
            )
        ]
    )
    assert stdio_auth.resolve_stdio_identity().id == "local-dev"

    # CLI: keys new-apikey, policy check, evidence verify/tail
    assert cli_main(["keys", "new-apikey", "--identity", "bot-1"]) == 0
    out = capsys.readouterr().out
    assert "mcpgw_bot-1_" in out
    assert "sha256:" in out

    pol_path = tmp_path / "policy.yaml"
    pol_path.write_text("version: 1\nrules: []\n", encoding="utf-8")
    assert cli_main(["policy", "check", str(pol_path)]) == 0
    assert cli_main(["policy", "check", str(tmp_path / "missing.yaml")]) == 1

    db_path = tmp_path / "ev.db"
    store = EvidenceStore(db_path)
    store.append_sync(
        EvidenceInput(kind="call", identity="local-dev", decision="allow", reason="allow.rule")
    )
    store.close()
    assert cli_main(["evidence", "verify", "--db", str(db_path)]) == 0
    assert cli_main(["evidence", "tail", "--db", str(db_path), "-n", "5"]) == 0

    # Tamper and verify CLI reports failure.
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE evidence SET decision = 'deny' WHERE seq = 1")
    conn.commit()
    conn.close()
    assert cli_main(["evidence", "verify", "--db", str(db_path)]) == 1


@given(
    server=st.sampled_from(["fs", "time", "sink", "git"]),
    tool=st.sampled_from(["read_file", "write_file", "get_current_time", "send_email"]),
    groups=st.lists(st.sampled_from(["engineers", "agents", "guests"]), max_size=3),
    tier=st.sampled_from(["high", "medium", "low"]),
    mode=st.sampled_from(["off", "audit", "enforce"]),
)
def test_p2_h_01_evaluate_fast_is_deterministic(
    server: str,
    tool: str,
    groups: list[str],
    tier: str,
    mode: Literal["off", "audit", "enforce"],
) -> None:
    """P2-H-01: evaluate_fast produces identical decisions for identical inputs."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(
            PolicyRule(
                id="r1",
                match=PolicyMatch(group="engineers", server="fs", tool="read_*"),
                decision="allow",
            ),
            PolicyRule(id="r2", match=PolicyMatch(server="sink"), decision="deny"),
        ),
    )
    ctx = _ctx(groups=tuple(groups))
    op = Operation("tools/call", server, tool, trust_tier=tier)
    d1 = evaluate_fast(policy, ctx, op, mode=mode, now=1.0)
    d2 = evaluate_fast(policy, ctx, op, mode=mode, now=1.0)
    assert d1 == d2


@given(
    server=st.sampled_from(["fs", "time", "sink"]),
    tool=st.sampled_from(["read_file", "write_file", "get_current_time", "send_email"]),
    prepend_server=st.sampled_from(["fs", "time", "sink"]),
)
def test_p2_h_02_prepending_deny_rule_never_turns_deny_into_allow(
    server: str,
    tool: str,
    prepend_server: str,
) -> None:
    """P2-H-02: Prepending a deny rule never flips a deny decision into allow."""
    base = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(
            PolicyRule(
                id="allow-fs-read", match=PolicyMatch(server="fs", tool="read_*"), decision="allow"
            ),
        ),
    )
    ctx = _ctx()
    op = Operation("tools/call", server, tool)
    d_base = evaluate_fast(base, ctx, op, mode="enforce")

    prepended = Policy(
        version=1,
        policy_version="b" * 12,
        rules=(
            PolicyRule(id="extra-deny", match=PolicyMatch(server=prepend_server), decision="deny"),
            *base.rules,
        ),
    )
    d_after = evaluate_fast(prepended, ctx, op, mode="enforce")
    if d_base.verdict == "deny":
        assert d_after.verdict == "deny"


@given(
    server=st.text(min_size=1, max_size=12, alphabet="abcdefghijklmnopqrstuvwxyz"),
    tool=st.text(min_size=1, max_size=16, alphabet="abcdefghijklmnopqrstuvwxyz_"),
)
def test_p2_h_03_unmatched_tools_never_allowed_in_enforce_mode(server: str, tool: str) -> None:
    """P2-H-03: Tools not matching any allow rule are never allowed in enforce mode."""
    policy = Policy(
        version=1,
        policy_version="a" * 12,
        rules=(
            PolicyRule(
                id="only-exact",
                match=PolicyMatch(server="exactserver", tool="exact_tool"),
                decision="allow",
            ),
        ),
    )
    if (server, tool) == ("exactserver", "exact_tool"):
        return
    dec = evaluate_fast(policy, _ctx(), Operation("tools/call", server, tool), mode="enforce")
    assert dec.verdict == "deny"


async def test_bearer_middleware_and_gateway_enforce_in_process(tmp_path: Path) -> None:
    import anyio
    import yaml
    from mcp import ClientSession, types
    from mcp.server import NotificationOptions

    from mcpgw.edge.gateway import GatewayServer
    from mcpgw.registry import GatewayConfig
    from tests.unit.test_phase1_edge_and_cli import _FakeUpstream

    key, key_hash = generate_api_key("svc")
    db_path = tmp_path / "gw.db"
    pol_path = tmp_path / "pol.yaml"
    pol_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow-ok",
                        "match": {"group": "engineers", "server": "s", "tool": "ok"},
                        "decision": "allow",
                    },
                    {"id": "ask-q", "match": {"server": "s", "tool": "askme"}, "decision": "ask"},
                ],
                "limits": [{"id": "lim", "match": {"group": "engineers"}, "calls_per_minute": 5}],
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "gw.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "mode": "enforce",
                "storage": {"url": f"sqlite:///{db_path}"},
                "policy_file": str(pol_path),
                "identities": [
                    {"id": "local-dev", "groups": ["engineers"], "auth": {"type": "stdio_config"}},
                    {
                        "id": "svc",
                        "groups": ["engineers"],
                        "auth": {"type": "api_key", "key_hash": key_hash},
                    },
                ],
                "servers": [],
            }
        ),
        encoding="utf-8",
    )
    from mcpgw.registry import load_config

    cfg: GatewayConfig = load_config(cfg_path)
    gw = GatewayServer(cfg, config_dir=tmp_path)
    gw.registry = __import__("mcpgw.registry", fromlist=["UpstreamRegistry"]).UpstreamRegistry(
        {
            "s": _FakeUpstream(
                "s",
                [
                    types.Tool(name="ok", description="", input_schema={"type": "object"}),
                    types.Tool(name="askme", description="", input_schema={"type": "object"}),
                    types.Tool(name="no", description="", input_schema={"type": "object"}),
                ],
            )
        },
        on_catalog_changed=gw._broadcast_tools_changed,
    )

    # Test ASGI Bearer middleware directly (missing auth, valid auth, non-http scope).
    captured: list[dict[str, Any]] = []

    async def dummy_app(scope: Any, receive: Any, send: Any) -> None:
        captured.append(dict(cast(dict[str, Any], scope)))

    app = gw.build_http_app()
    assert app is not None

    from mcpgw.edge.gateway import _BearerAuthMiddleware

    mw = _BearerAuthMiddleware(dummy_app, gw)
    sent: list[dict[str, Any]] = []

    async def fake_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b""}

    async def fake_send(msg: Any) -> None:
        sent.append(dict(msg))

    await mw({"type": "lifespan"}, fake_receive, fake_send)
    assert len(captured) == 1

    await mw({"type": "http", "headers": []}, fake_receive, fake_send)
    assert sent[0]["status"] == 401

    await mw(
        {"type": "http", "headers": [(b"authorization", f"Bearer {key}".encode("ascii"))]},
        fake_receive,
        fake_send,
    )
    assert captured[-1]["mcpgw_identity"].id == "svc"

    # Test in-process enforce list_tools filtering & call_tool decisions.
    c2s_w, c2s_r = anyio.create_memory_object_stream[Any](16)
    s2c_w, s2c_r = anyio.create_memory_object_stream[Any](16)
    async with gw.lifespan_context():
        init_opts = gw.server.create_initialization_options(NotificationOptions(tools_changed=True))
        async with anyio.create_task_group() as tg:
            tg.start_soon(gw.server.run, c2s_r, s2c_w, init_opts)
            async with ClientSession(s2c_r, c2s_w) as client:
                await client.initialize()
                listed = {t.name for t in (await client.list_tools()).tools}
                assert listed == {"s__ok"}
                assert not (await client.call_tool("s__ok", {"a": 1})).is_error
                ask_res = await client.call_tool("s__askme", {})
                assert ask_res.is_error
                no_res = await client.call_tool("s__no", {})
                assert no_res.is_error
                tg.cancel_scope.cancel()

    # Verify CLI --config resolution for evidence verify & tail.
    assert cli_main(["evidence", "verify", "--config", str(cfg_path)]) == 0
    assert cli_main(["evidence", "tail", "--config", str(cfg_path), "-n", "10"]) == 0
    assert cli_main(["policy", "check"]) == 2
