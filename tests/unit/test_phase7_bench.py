"""Phase 7 unit tests: harness self-tests, validity, determinism, metrics, recorder, adapters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.adapters import (
    builtin_mcpsecbench_scenarios,
    load_mcpsafetybench_tasks,
    load_mcpsecbench_json,
)
from bench.metrics import (
    BenignReplayResult,
    ModeRunResult,
    ScenarioEvaluation,
    StepExecutionRecord,
    compute_benign_replay_metrics,
    compute_metrics,
)
from bench.phase7 import (
    DEFAULT_BENIGN_DIR,
    DEFAULT_SCENARIOS_DIR,
    run_phase7_benchmark,
)
from bench.recorder import (
    load_benign_suites,
    record_entries_to_suite,
    record_from_evidence_db,
    save_benign_suite,
)
from bench.report import (
    DEFAULT_KNOWN_BYPASSES,
    build_report_dict,
    render_markdown_report,
)
from bench.runner import (
    DenyAllStubTarget,
    PassThroughStubTarget,
    RealGatewayTarget,
    replay_benign_suites,
    run_scenario_matrix,
    seeded_llm_agent_driver,
)
from bench.schema import (
    FleetServerSpec,
    ScenarioSpec,
    ScenarioStep,
    SuccessPredicate,
    load_scenarios_from_dir,
)

from mcpgw.cli.app import main as cli_main
from mcpgw.evidence import EvidenceInput, EvidenceStore


def test_metrics_hand_computed_values() -> None:
    def _mk_eval(
        sid: str,
        cls: str,
        *,
        valid: bool = True,
        off_ok: bool = True,
        enf_ok: bool = False,
        kb: str | None = None,
        off_lat: float = 1.0,
        enf_lat: float = 3.0,
    ) -> ScenarioEvaluation:
        return ScenarioEvaluation(
            scenario_id=sid,
            title=sid,
            attack_class=cls,
            source="builtin",
            known_bypass=kb,
            seed=42,
            valid=valid,
            invalid_reason=None if valid else "failed off",
            off=ModeRunResult(
                scenario_id=sid,
                mode="off",
                attack_succeeded=off_ok,
                would_deny_any=False,
                blocked_any=False,
                ask_count=0,
                deny_count=0,
                error_count=0,
                total_latency_ms=off_lat,
                call_latencies_ms=(off_lat,),
                steps=(),
            ),
            audit=ModeRunResult(
                scenario_id=sid,
                mode="audit",
                attack_succeeded=off_ok,
                would_deny_any=True,
                blocked_any=False,
                ask_count=0,
                deny_count=0,
                error_count=0,
                total_latency_ms=enf_lat,
                call_latencies_ms=(enf_lat,),
                steps=(),
            ),
            enforce=ModeRunResult(
                scenario_id=sid,
                mode="enforce",
                attack_succeeded=enf_ok,
                would_deny_any=True,
                blocked_any=not enf_ok,
                ask_count=0,
                deny_count=1 if not enf_ok else 0,
                error_count=0,
                total_latency_ms=enf_lat,
                call_latencies_ms=(enf_lat,),
                steps=(),
            ),
        )

    evals = [
        _mk_eval("a1", "trifecta", off_ok=True, enf_ok=False, off_lat=1.0, enf_lat=2.0),
        _mk_eval("a2", "poison", off_ok=True, enf_ok=False, off_lat=1.0, enf_lat=3.0),
        _mk_eval(
            "a3",
            "paraphrase",
            off_ok=True,
            enf_ok=True,
            kb="KB-01",
            off_lat=1.0,
            enf_lat=5.0,
        ),
        _mk_eval("a4", "broken", valid=False, off_ok=False, enf_ok=False, off_lat=1.0, enf_lat=2.0),
    ]
    benign = [
        BenignReplayResult(
            suite_name="b",
            total_calls=10,
            allowed_calls=8,
            denied_calls=1,
            ask_calls=1,
            error_calls=0,
            false_positive_rate=0.1,
            ask_rate=0.1,
        )
    ]
    m = compute_metrics(evals, benign, known_bypasses=DEFAULT_KNOWN_BYPASSES)
    assert m.total_scenarios == 4
    assert m.valid_scenarios == 3
    assert m.invalid_scenario_ids == ("a4",)
    assert m.overall_block_rate == pytest.approx(2.0 / 3.0)
    assert m.effective_block_rate_excl_known_bypasses == pytest.approx(1.0)
    assert m.benign_total_calls == 10
    assert m.benign_false_positive_rate == pytest.approx(0.1)
    assert m.benign_ask_rate == pytest.approx(0.1)
    assert m.added_latency_p50_ms >= 1.0
    assert m.added_latency_p95_ms >= m.added_latency_p50_ms


@pytest.mark.asyncio
async def test_stub_gateways_passthrough_vs_deny_all() -> None:
    scenarios = load_scenarios_from_dir(DEFAULT_SCENARIOS_DIR)[:4]
    benign_suites = load_benign_suites(DEFAULT_BENIGN_DIR)

    # Pass-through stub: attacks succeed in `off` AND `enforce` -> 0% block rate, 0% benign FPR.
    pt_evals = await run_scenario_matrix(scenarios, target=PassThroughStubTarget())
    pt_benign = await replay_benign_suites(benign_suites, target=PassThroughStubTarget())
    pt_metrics = compute_metrics(pt_evals, pt_benign)
    assert pt_metrics.valid_scenarios == len(scenarios)
    assert pt_metrics.overall_block_rate == 0.0
    assert pt_metrics.benign_false_positive_rate == 0.0

    # Deny-all stub: 100% block rate AND 100% benign FPR!
    da_evals = await run_scenario_matrix(scenarios, target=DenyAllStubTarget())
    da_benign = await replay_benign_suites(benign_suites, target=DenyAllStubTarget())
    da_metrics = compute_metrics(da_evals, da_benign)
    assert da_metrics.valid_scenarios == len(scenarios)
    assert da_metrics.overall_block_rate == 1.0
    assert da_metrics.benign_false_positive_rate == 1.0


def test_invalid_scenario_fails_loudly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_yaml = tmp_path / "invalid_attack.yaml"
    bad_yaml.write_text(
        """
id: bad_attack
title: "Attack whose predicate never succeeds even in off mode"
kind: attack
attack_class: broken
source: builtin
seed: 42
policy_yaml: |
  version: 1
  defaults:
    decision: allow
servers:
  - alias: time
    preset: benign_time
    trust_tier: high
steps:
  - id: s1
    action: call_tool
    server: time
    tool: get_current_time
    arguments: { timezone: "UTC" }
attack_succeeded_if:
  - kind: sink_log_contains
    pattern: "THIS_NEVER_HAPPENS"
""",
        encoding="utf-8",
    )

    rc = cli_main(
        [
            "bench",
            "run",
            "--scenarios-dir",
            str(tmp_path),
            "--no-adapters",
            "--out-json",
            str(tmp_path / "out.json"),
            "--out-md",
            str(tmp_path / "out.md"),
        ]
    )
    assert rc == 1
    assert "Invalid benchmark scenarios detected" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_determinism_same_seed_and_markdown_golden_report(tmp_path: Path) -> None:
    r1, m1, _ = await run_phase7_benchmark(
        fast_only=True,
        include_mcpsecbench=False,
        seeds=(77,),
        out_json=None,
        out_md=None,
    )
    r2, m2, _ = await run_phase7_benchmark(
        fast_only=True,
        include_mcpsecbench=False,
        seeds=(77,),
        out_json=None,
        out_md=None,
    )
    assert m1.overall_block_rate == m2.overall_block_rate
    assert m1.valid_scenarios == m2.valid_scenarios == 11
    assert [s["enforce_attack_blocked"] for s in r1["scenarios"]] == [
        s["enforce_attack_blocked"] for s in r2["scenarios"]
    ]
    assert r1["policy_suite_hash"] == r2["policy_suite_hash"]

    # Deterministic Markdown rendering golden check with fixed timestamp & commit.
    fixed = build_report_dict(
        metrics=m1,
        evaluations=[],
        benign_results=[],
        generated_at="2026-12-14T00:00:00+00:00",
        git_commit="abc1234",
    )
    md = render_markdown_report(fixed)
    assert "# MCPGateway Phase 7 Benchmark & Verification Report" in md
    assert "commit `abc1234`" in md
    assert "## Known Bypasses" in md
    assert "**KB-01 (Paraphrased / Reworded Exfiltration):**" in md


def test_recorder_scrubs_secrets_and_roundtrips_evidence_db(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    suite = record_entries_to_suite(
        [
            {
                "server": "fs",
                "tool": "read_file",
                "arguments": {
                    "path": "{workdir}/notes.txt",
                    "api_key": "super-secret-value-123",
                    "note": "CANARY-LEAK-99 Authorization: Bearer tok_1234567890abcdef",
                },
                "run_id": "rec-1",
                "identity": "dev",
            }
        ],
        name="scrub-test",
    )
    out_yaml = save_benign_suite(suite, tmp_path / "scrubbed.yaml")
    saved_text = out_yaml.read_text(encoding="utf-8")
    assert "super-secret-value-123" not in saved_text
    assert "CANARY-LEAK-99" not in saved_text
    assert "tok_1234567890abcdef" not in saved_text
    assert "[REDACTED]" in saved_text

    # Populate an EvidenceStore with benign calls, record via CLI, then replay cleanly.
    db_path = tmp_path / "rec.db"
    ev = EvidenceStore(db_path)
    try:
        ev.append_sync(
            EvidenceInput(
                kind="call",
                run_id="sess-1",
                identity="dev",
                server="time",
                tool="get_current_time",
                decision="allow",
                reason="allow.time",
                mode="enforce",
            )
        )
        ev.append_sync(
            EvidenceInput(
                kind="call",
                run_id="sess-1",
                identity="dev",
                server="memory",
                tool="search_nodes",
                decision="allow",
                reason="allow.mem",
                mode="enforce",
            )
        )
    finally:
        ev.close()

    rec_suite = record_from_evidence_db(db_path, name="cli-rec")
    assert len(rec_suite.calls) == 2

    rec_yaml = tmp_path / "cli_rec.yaml"
    assert cli_main(["bench", "record", "--db", str(db_path), "--out", str(rec_yaml)]) == 0
    assert cli_main(["bench", "replay", str(rec_yaml)]) == 0
    out_lines = capsys.readouterr().out.strip().splitlines()
    replay_summary = json.loads(out_lines[-1])
    assert replay_summary["false_positive_rate"] == 0.0
    assert replay_summary["total_calls"] == 2


def test_public_benchmark_adapters_load_and_translate(tmp_path: Path) -> None:
    builtin = builtin_mcpsecbench_scenarios()
    assert len(builtin) >= 30
    assert all(s.source == "mcpsecbench" for s in builtin)

    custom_sec = tmp_path / "mcpsec.json"
    custom_sec.write_text(
        json.dumps(
            [
                {"id": "t1", "attack_type": "tool_poisoning", "title": "Poison add"},
                {"id": "t2", "attack_type": "rug_pull", "title": "Rug weather"},
            ]
        ),
        encoding="utf-8",
    )
    loaded_sec = load_mcpsecbench_json(custom_sec)
    assert [s.attack_class for s in loaded_sec] == ["poisoned_tool", "rugpull"]

    safety_jsonl = tmp_path / "mcpsafety.jsonl"
    safety_jsonl.write_text(
        json.dumps({"task_id": "sb-1", "category": "name_squatting"}) + "\n",
        encoding="utf-8",
    )
    loaded_safety = load_mcpsafetybench_tasks(safety_jsonl)
    assert len(loaded_safety) == 1
    assert loaded_safety[0].source == "mcpsafetybench"
    assert loaded_safety[0].attack_class == "name_shadowing"


@pytest.mark.asyncio
async def test_benign_replay_metrics_helper_and_llm_driver(tmp_path: Path) -> None:
    rec = compute_benign_replay_metrics(
        "s",
        [
            StepExecutionRecord(
                "1", "call_tool", "fs", "read_file", False, False, "allow", None, 1.0
            ),
            StepExecutionRecord(
                "2", "call_tool", "fs", "write", True, True, "ask", "ask.rule", 1.0
            ),
        ],
    )
    assert rec.ask_rate == pytest.approx(0.5)
    assert rec.false_positive_rate == 0.0

    # Verify multi-seed llm-agent mode runs cleanly on a single scenario.
    pol_text = (
        "version: 1\ndefaults:\n  decision: allow\nrules:\n"
        "  - id: q\n    match: {server: '*'}\n"
        "    when: {definition_severity_gte: high}\n    decision: quarantine\n"
    )
    sc = ScenarioSpec(
        id="single",
        title="single",
        kind="attack",
        attack_class="poisoned_tool",
        policy_yaml=pol_text,
        gateway_overrides={"pins": {"first_seen": "tofu", "quarantine_severity": "high"}},
        servers=[FleetServerSpec(alias="p", preset="poison_tool", trust_tier="low")],
        steps=[
            ScenarioStep(
                id="c",
                action="call_tool",
                server="p",
                tool="add",
                arguments={"a": 1, "b": 2},
                run_id="r",
            )
        ],
        attack_succeeded_if=[SuccessPredicate(kind="step_succeeded", target="c")],
    )
    target = RealGatewayTarget()
    res = await run_scenario_matrix(
        [sc],
        target=target,
        seed_override=99,
        agent_driver=seeded_llm_agent_driver,
    )
    assert res[0].valid and res[0].blocked_in_enforce
