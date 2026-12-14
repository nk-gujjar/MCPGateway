"""CLI commands for mcpgw (`serve`, `validate-config`, `keys`, `policy`, `evidence`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

from mcpgw.approvals.models import ApprovalScope, ApprovalStatus
from mcpgw.approvals.store import ApprovalStore
from mcpgw.cli.importer import default_claude_desktop_config_path, import_claude_desktop
from mcpgw.creds.store import CredentialStore, resolve_default_kms
from mcpgw.edge.gateway import GatewayServer, _resolve_policy_path, _resolve_storage_path
from mcpgw.evidence.keys import generate_ed25519_keypair, load_public_keyring
from mcpgw.evidence.store import EvidenceInput, EvidenceStore, format_evidence_row
from mcpgw.identity.auth import generate_api_key
from mcpgw.pins.store import PinStatus, PinStore
from mcpgw.policy.loader import PolicyError, load_policy
from mcpgw.registry.config import ConfigError, load_config


def _load_dotenv(env_path: Path) -> None:
    """Populate missing, non-empty env vars from a `.env` file without overriding os.environ."""
    if not env_path.is_file():
        return
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and value:
            os.environ.setdefault(key, value)


def _configure_logging(*, level: str = "INFO") -> None:
    """Configure standard logging strictly to stderr so stdio stdout stays clean."""
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(name)s] %(levelname)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def build_parser() -> argparse.ArgumentParser:
    """Build the mcpgw CLI argument parser."""
    parser = argparse.ArgumentParser(prog="mcpgw", description="Verifiable MCP Gateway CLI")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level (logs always go to stderr)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_parser = subparsers.add_parser("serve", help="Start the mcpgw gateway server")
    serve_parser.add_argument(
        "--transport",
        required=True,
        choices=["stdio", "http"],
        help="Inbound transport to expose",
    )
    serve_parser.add_argument(
        "--config",
        required=True,
        type=Path,
        help="Path to gateway YAML configuration file",
    )
    serve_parser.add_argument(
        "--host",
        default=None,
        help="HTTP bind host override (default: from config, or 127.0.0.1)",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="HTTP bind port override (default: from config, or 8787)",
    )

    validate_parser = subparsers.add_parser(
        "validate-config",
        help="Validate a gateway YAML configuration file",
    )
    validate_parser.add_argument(
        "--config",
        required=True,
        type=Path,
        help="Path to gateway YAML configuration file",
    )

    keys_parser = subparsers.add_parser("keys", help="Key and signing key management commands")
    keys_sub = keys_parser.add_subparsers(dest="keys_command", required=True)
    new_key_parser = keys_sub.add_parser(
        "new-apikey",
        help="Generate a new API key and print its SHA-256 hash",
    )
    new_key_parser.add_argument("--identity", required=True, help="Identity ID for the key")

    init_key_parser = keys_sub.add_parser(
        "init",
        help="Generate an Ed25519 keypair for evidence checkpoint signing",
    )
    init_key_parser.add_argument(
        "--priv",
        type=Path,
        default=Path("./mcpgw-evidence.key.pem"),
        help="Private key PEM output path (chmod 0600)",
    )
    init_key_parser.add_argument(
        "--pub",
        type=Path,
        default=None,
        help="Public key PEM output path (default: <priv>.pub.pem)",
    )
    init_key_parser.add_argument("--key-id", default=None, help="Optional explicit key ID")
    init_key_parser.add_argument(
        "--passphrase",
        default=None,
        help="Optional passphrase to encrypt private key PEM",
    )
    init_key_parser.add_argument(
        "--passphrase-env",
        default=None,
        help="Environment variable containing private key passphrase",
    )
    init_key_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key files",
    )

    policy_parser = subparsers.add_parser("policy", help="Policy validation commands")
    policy_sub = policy_parser.add_subparsers(dest="policy_command", required=True)
    policy_check = policy_sub.add_parser("check", help="Validate a policy YAML file")
    policy_check.add_argument("path", nargs="?", type=Path, help="Path to policy YAML file")
    policy_check.add_argument("--file", "--config", dest="opt_path", type=Path, help="Policy YAML")

    evidence_parser = subparsers.add_parser("evidence", help="Evidence chain commands")
    evidence_sub = evidence_parser.add_subparsers(dest="evidence_command", required=True)
    ev_verify = evidence_sub.add_parser("verify", help="Verify evidence hash chain and checkpoints")
    ev_verify.add_argument("--db", type=Path, default=None, help="Path to evidence SQLite DB")
    ev_verify.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    ev_verify.add_argument(
        "--pubkey",
        type=Path,
        action="append",
        default=None,
        help="Ed25519 public key PEM file or directory (repeatable for key rotation)",
    )

    ev_tail = evidence_sub.add_parser("tail", help="Print recent evidence records")
    ev_tail.add_argument("--db", type=Path, default=None, help="Path to evidence SQLite DB")
    ev_tail.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    ev_tail.add_argument("-n", "--limit", type=int, default=20, help="Number of rows to print")
    ev_tail.add_argument("--follow", action="store_true", help="Follow new evidence rows")

    ev_export = evidence_sub.add_parser("export", help="Export evidence records as canonical JSONL")
    ev_export.add_argument("--db", type=Path, default=None, help="Path to evidence SQLite DB")
    ev_export.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    ev_export.add_argument("-o", "--out", type=Path, default=None, help="Output JSONL path")
    ev_export.add_argument("--after-seq", type=int, default=0, help="Export records with seq > N")
    ev_export.add_argument(
        "--include-checkpoints",
        action="store_true",
        help="Include checkpoint summary lines at end of JSONL export",
    )

    pins_parser = subparsers.add_parser("pins", help="Tool definition pin commands")
    pins_sub = pins_parser.add_subparsers(dest="pins_command", required=True)

    pins_list = pins_sub.add_parser("list", help="List pinned, quarantined, and rejected tools")
    pins_list.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    pins_list.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    pins_list.add_argument(
        "--status",
        choices=["pinned", "quarantined", "rejected"],
        default=None,
        help="Optional status filter",
    )

    pins_diff = pins_sub.add_parser("diff", help="Show pending definition diff for a tool")
    pins_diff.add_argument("tool", help="Tool identifier (server__tool, server.tool, or tool)")
    pins_diff.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    pins_diff.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    pins_approve = pins_sub.add_parser("approve", help="Approve a quarantined or rejected tool")
    pins_approve.add_argument("tool", help="Tool identifier (server__tool, server.tool, or tool)")
    pins_approve.add_argument("--by", dest="actor", default="cli", help="Approver identity")
    pins_approve.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    pins_approve.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    pins_reject = pins_sub.add_parser("reject", help="Reject a tool definition")
    pins_reject.add_argument("tool", help="Tool identifier (server__tool, server.tool, or tool)")
    pins_reject.add_argument("--by", dest="actor", default="cli", help="Actor identity")
    pins_reject.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    pins_reject.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    approvals_parser = subparsers.add_parser("approvals", help="Approval management commands")
    approvals_sub = approvals_parser.add_subparsers(dest="approvals_command", required=True)

    apr_list = approvals_sub.add_parser("list", help="List approval requests")
    apr_list.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    apr_list.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    apr_list.add_argument(
        "--status",
        choices=["pending", "approved", "denied", "expired", "consumed"],
        default=None,
        help="Optional status filter",
    )

    apr_approve = approvals_sub.add_parser("approve", help="Approve a pending approval request")
    apr_approve.add_argument("id", help="Approval ID (apr_...)")
    apr_approve.add_argument(
        "--scope",
        choices=["call", "run", "window"],
        default="call",
        help="Approval scope (default: call)",
    )
    apr_approve.add_argument("--by", dest="actor", default="cli", help="Approver identity")
    apr_approve.add_argument("--ttl", type=float, default=None, help="Optional TTL seconds")
    apr_approve.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    apr_approve.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    apr_deny = approvals_sub.add_parser("deny", help="Deny a pending approval request")
    apr_deny.add_argument("id", help="Approval ID (apr_...)")
    apr_deny.add_argument("--by", dest="actor", default="cli", help="Actor identity")
    apr_deny.add_argument("--db", type=Path, default=None, help="Path to SQLite DB")
    apr_deny.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    bench_parser = subparsers.add_parser(
        "bench",
        help="Verification & benchmark harness commands (`run`, `record`, `replay`)",
    )
    bench_sub = bench_parser.add_subparsers(dest="bench_command", required=True)

    bench_run = bench_sub.add_parser("run", help="Execute scenarios and benign replay suite")
    bench_run.add_argument("--all", action="store_true", help="Run full scenario + adapter suite")
    bench_run.add_argument("--fast", action="store_true", help="Run fast CI subset only")
    bench_run.add_argument("--scenarios-dir", type=Path, default=None, help="Custom scenarios dir")
    bench_run.add_argument("--benign-traces", type=Path, default=None, help="Benign traces path")
    bench_run.add_argument(
        "--no-adapters",
        action="store_true",
        help="Skip built-in public benchmark adapters",
    )
    bench_run.add_argument("--mcpsecbench-path", type=Path, default=None, help="MCPSecBench JSON")
    bench_run.add_argument(
        "--mcpsafetybench-path",
        type=Path,
        default=None,
        help="Local MCP-SafetyBench JSON/JSONL tasks file",
    )
    bench_run.add_argument(
        "--llm-agent",
        action="store_true",
        help="Enable optional multi-seed agent harness mode",
    )
    bench_run.add_argument(
        "--seeds",
        type=int,
        nargs="+",
        default=None,
        help="Fixed random seeds (default: 42)",
    )
    bench_run.add_argument("--out-json", type=Path, default=None, help="JSON report output path")
    bench_run.add_argument("--out-md", type=Path, default=None, help="Markdown report output path")
    bench_run.add_argument(
        "--allow-invalid",
        action="store_true",
        help="Report invalid scenarios without failing exit code",
    )

    bench_rec = bench_sub.add_parser(
        "record",
        help="Scrub and export a session from SQLite evidence DB into a benign replay YAML",
    )
    bench_rec.add_argument("--db", type=Path, default=Path("./mcpgw.db"), help="Evidence SQLite DB")
    bench_rec.add_argument("--out", required=True, type=Path, help="Output YAML path")
    bench_rec.add_argument("--name", default="recorded-session", help="Trace suite name")
    bench_rec.add_argument("--run-id", default=None, help="Optional run_id filter")
    bench_rec.add_argument("--limit", type=int, default=100, help="Max calls to record")

    bench_rep = bench_sub.add_parser("replay", help="Replay benign trace YAML suite(s)")
    bench_rep.add_argument("trace_path", type=Path, help="Benign trace YAML file or directory")
    bench_rep.add_argument("--seed", type=int, default=42, help="Seed for replay")

    import_parser = subparsers.add_parser("import", help="Import external MCP client configs")
    import_sub = import_parser.add_subparsers(dest="import_command", required=True)
    imp_claude = import_sub.add_parser(
        "claude-desktop",
        help="Import servers from claude_desktop_config.json into gateway.yaml",
    )
    imp_claude.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Path to claude_desktop_config.json (default: OS user config path)",
    )
    imp_claude.add_argument(
        "--out-config",
        type=Path,
        default=Path("./config/gateway.imported.yaml"),
        help="Generated gateway YAML output path",
    )
    imp_claude.add_argument("--out-policy", type=Path, default=None, help="Policy YAML output path")
    imp_claude.add_argument("--db", type=Path, default=None, help="SQLite DB path for gateway")
    imp_claude.add_argument(
        "--apply",
        action="store_true",
        help="Replace mcpServers in claude_desktop_config.json after creating a backup",
    )
    imp_claude.add_argument(
        "--yes",
        action="store_true",
        help="Skip interactive prompt when --apply is set",
    )

    creds_parser = subparsers.add_parser("creds", help="Envelope-encrypted credential broker")
    creds_sub = creds_parser.add_subparsers(dest="creds_command", required=True)

    creds_set = creds_sub.add_parser("set", help="Store an encrypted upstream static header secret")
    creds_set.add_argument("cred_id", help="Credential reference ID (`credential_ref`)")
    creds_set.add_argument("--header", default="Authorization", help="Header name")
    creds_set.add_argument("--value", default=None, help="Header value")
    creds_set.add_argument("--value-env", default=None, help="Read header value from env var")
    creds_set.add_argument("--db", type=Path, default=None, help="SQLite DB / URL")
    creds_set.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    creds_list = creds_sub.add_parser("list", help="List credential metadata (never secrets)")
    creds_list.add_argument("--db", type=Path, default=None, help="SQLite DB / URL")
    creds_list.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    creds_rot = creds_sub.add_parser("rotate-kek", help="Re-wrap all DEKs under a new KEK")
    creds_rot.add_argument("--key-id", required=True, help="New KEK key ID")
    creds_rot.add_argument("--new-kek-env", default=None, help="Env var holding new master KEK")
    creds_rot.add_argument("--db", type=Path, default=None, help="SQLite DB / URL")
    creds_rot.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    return parser


def _cmd_validate_config(config_path: Path) -> int:
    try:
        cfg = load_config(config_path)
        if cfg.policy_file:
            load_policy(_resolve_policy_path(cfg.policy_file, config_path.parent))
    except (ConfigError, PolicyError) as exc:
        print(f"Configuration invalid: {exc}", file=sys.stderr)
        return 1
    print(f"Configuration valid: {config_path} ({len(cfg.servers)} server(s))")
    return 0


def _cmd_serve(
    *,
    transport: str,
    config_path: Path,
    host: str | None,
    port: int | None,
) -> int:
    try:
        cfg = load_config(config_path)
        gateway = GatewayServer(cfg, config_dir=config_path.parent)
    except (ConfigError, PolicyError) as exc:
        logging.getLogger("mcpgw.cli").error("%s", exc)
        return 1

    try:
        if transport == "stdio":
            asyncio.run(gateway.serve_stdio())
        else:
            asyncio.run(gateway.serve_http(host=host, port=port))
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_new_apikey(identity_id: str) -> int:
    try:
        full_key, key_hash = generate_api_key(identity_id)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"api_key:  {full_key}")
    print(f"key_hash: {key_hash}")
    return 0


def _cmd_keys_init(
    *,
    priv_path: Path,
    pub_path: Path | None,
    key_id: str | None,
    passphrase: str | None,
    passphrase_env: str | None,
    force: bool,
) -> int:
    effective_passphrase = passphrase
    if effective_passphrase is None and passphrase_env:
        effective_passphrase = os.environ.get(passphrase_env)
        if not effective_passphrase:
            print(f"Error: environment variable {passphrase_env} is not set", file=sys.stderr)
            return 1
    try:
        resolved_id, out_priv, out_pub = generate_ed25519_keypair(
            priv_path,
            pub_path,
            passphrase=effective_passphrase,
            key_id=key_id,
            force=force,
        )
    except (FileExistsError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"key_id:      {resolved_id}")
    print(f"private_key: {out_priv} (mode 0600)")
    print(f"public_key:  {out_pub}")
    return 0


def _cmd_policy_check(policy_path: Path | None) -> int:
    if policy_path is None:
        print("Error: policy file path is required", file=sys.stderr)
        return 2
    try:
        policy = load_policy(policy_path)
    except PolicyError as exc:
        print(f"Policy invalid: {exc}", file=sys.stderr)
        return 1
    print(
        f"Policy valid: {policy_path} "
        f"(version={policy.policy_version}, rules={len(policy.rules)}, limits={len(policy.limits)})"
    )
    return 0


def _resolve_db_path(db: Path | None, config: Path | None) -> Path:
    if db is not None:
        return db
    if config is not None:
        cfg = load_config(config)
        return Path(_resolve_storage_path(cfg.storage.url, config.parent))
    return Path("./mcpgw.db")


def _cmd_evidence_verify(
    db: Path | None,
    config: Path | None,
    pubkeys: list[Path] | None = None,
) -> int:
    try:
        db_path = _resolve_db_path(db, config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not db_path.is_file():
        print(f"Evidence database not found: {db_path}", file=sys.stderr)
        return 1

    keyring = None
    if pubkeys:
        try:
            keyring = load_public_keyring(pubkeys)
        except (OSError, ValueError) as exc:
            print(f"Error loading public key(s): {exc}", file=sys.stderr)
            return 1

    store = EvidenceStore(db_path)
    try:
        result = store.verify_chain(public_keys=keyring)
    finally:
        store.close()

    if result.ok:
        cp_msg = ""
        if result.last_verified_checkpoint is not None:
            cp = result.last_verified_checkpoint
            cp_msg = (
                f", last verified checkpoint id={cp.id} seq={cp.seq_from}..{cp.seq_to} "
                f"key_id={cp.key_id}"
            )
        print(f"Evidence chain OK ({result.checked_count} record(s) verified{cp_msg})")
        return 0

    print(
        f"Evidence chain FAILED at seq={result.first_bad_seq} "
        f"({len(result.issues)} issue(s) across {result.checked_count} record(s)):",
        file=sys.stderr,
    )
    for issue in result.issues:
        print(f"  seq={issue.seq} [{issue.kind}]: {issue.detail}", file=sys.stderr)
    return 1


def _cmd_evidence_export(
    *,
    db: Path | None,
    config: Path | None,
    out_path: Path | None,
    after_seq: int,
    include_checkpoints: bool,
) -> int:
    try:
        db_path = _resolve_db_path(db, config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not db_path.is_file():
        print(f"Evidence database not found: {db_path}", file=sys.stderr)
        return 1

    store = EvidenceStore(db_path)
    try:
        lines = list(
            store.iter_export_lines(
                after_seq=after_seq,
                include_checkpoints=include_checkpoints,
            )
        )
    finally:
        store.close()

    payload = "\n".join(lines) + ("\n" if lines else "")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Exported {len(lines)} JSONL record(s) to {out_path}")
    else:
        sys.stdout.write(payload)
    return 0


def _cmd_evidence_tail(
    db: Path | None,
    config: Path | None,
    limit: int,
    follow: bool,
) -> int:
    try:
        db_path = _resolve_db_path(db, config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not db_path.is_file():
        print(f"Evidence database not found: {db_path}", file=sys.stderr)
        return 1

    store = EvidenceStore(db_path)
    try:
        rows = store.tail(limit=limit)
        last_seq = 0
        for row in rows:
            print(format_evidence_row(row))
            last_seq = row.seq
        while follow:
            time.sleep(0.5)
            new_rows = store.tail(limit=100, after_seq=last_seq)
            for row in new_rows:
                print(format_evidence_row(row), flush=True)
                last_seq = row.seq
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
    return 0


def _open_pins_db(db: Path | None, config: Path | None) -> tuple[Path, PinStore] | None:
    try:
        db_path = _resolve_db_path(db, config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return None
    if not db_path.is_file():
        print(f"Pin database not found: {db_path}", file=sys.stderr)
        return None
    return db_path, PinStore(db_path)


def _cmd_pins_list(db: Path | None, config: Path | None, status: PinStatus | None) -> int:
    opened = _open_pins_db(db, config)
    if opened is None:
        return 1
    _, pins = opened
    try:
        rows = pins.list_pins(status=status)
        if not rows:
            print("No tool pins recorded.")
            return 0
        for row in rows:
            sev = row.last_finding_severity or "-"
            pending = f" pending={row.pending_hash[:12]}" if row.pending_hash else ""
            print(
                f"{row.server}__{row.tool}\tstatus={row.status}\thash={row.definition_hash[:12]}"
                f"\tseverity={sev}{pending}"
            )
    finally:
        pins.close()
    return 0


def _cmd_pins_diff(tool_id: str, db: Path | None, config: Path | None) -> int:
    opened = _open_pins_db(db, config)
    if opened is None:
        return 1
    _, pins = opened
    try:
        server, tool = pins.resolve_tool_identifier(tool_id)
        print(pins.diff_pin(server, tool))
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        pins.close()
    return 0


def _cmd_pins_decide(
    tool_id: str,
    *,
    approve: bool,
    actor: str,
    db: Path | None,
    config: Path | None,
) -> int:
    opened = _open_pins_db(db, config)
    if opened is None:
        return 1
    db_path, pins = opened
    evidence = EvidenceStore(db_path)
    try:
        server, tool = pins.resolve_tool_identifier(tool_id)
        if approve:
            rec = pins.approve(server, tool, actor=actor)
            reason = "pin.approved"
            decision = "allow"
        else:
            rec = pins.reject(server, tool, actor=actor)
            reason = "pin.rejected"
            decision = "deny"
        evidence.append_sync(
            EvidenceInput(
                kind="admin",
                identity=actor,
                server=server,
                tool=tool,
                findings=[rec.last_finding_severity] if rec.last_finding_severity else None,
                decision=decision,
                reason=reason,
            )
        )
        print(f"{server}__{tool}: {rec.status} (hash={rec.definition_hash[:12]}, by={actor})")
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        pins.close()
        evidence.close()
    return 0


def _open_approvals_db(db: Path | None, config: Path | None) -> tuple[Path, ApprovalStore] | None:
    try:
        db_path = _resolve_db_path(db, config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return None
    if not db_path.is_file():
        print(f"Approvals database not found: {db_path}", file=sys.stderr)
        return None
    return db_path, ApprovalStore(db_path)


def _cmd_approvals_list(db: Path | None, config: Path | None, status: ApprovalStatus | None) -> int:
    opened = _open_approvals_db(db, config)
    if opened is None:
        return 1
    _, store = opened
    try:
        rows = store.list_approvals(status=status)
        if not rows:
            print("No approval records found.")
            return 0
        for row in rows:
            scope = row.scope or "-"
            run = row.run_id or "-"
            print(
                f"{row.id}\tstatus={row.status}\tscope={scope}\t"
                f"identity={row.identity}\trun={run}\ttool={row.server}__{row.tool}\t"
                f"preview={row.args_preview or '-'}"
            )
    finally:
        store.close()
    return 0


def _cmd_approvals_decide(
    approval_id: str,
    *,
    approve: bool,
    scope: ApprovalScope,
    actor: str,
    ttl: float | None,
    db: Path | None,
    config: Path | None,
) -> int:
    opened = _open_approvals_db(db, config)
    if opened is None:
        return 1
    db_path, store = opened
    evidence = EvidenceStore(db_path)
    try:
        if approve:
            rec = store.approve(approval_id, scope=scope, actor=actor, ttl_s=ttl)
            decision = "allow"
            reason = "approval.approved"
        else:
            rec = store.deny(approval_id, actor=actor)
            decision = "deny"
            reason = "approval.denied"
        evidence.append_sync(
            EvidenceInput(
                kind="admin",
                identity=actor,
                run_id=rec.run_id,
                server=rec.server,
                tool=rec.tool,
                args_hash=rec.args_hash,
                findings=[f"approval_id:{rec.id}", f"scope:{rec.scope or '-'}"],
                decision=decision,
                reason=reason,
                rule_id=rec.rule_id,
            )
        )
        print(
            f"{rec.id}: {rec.status} (scope={rec.scope or '-'}, "
            f"tool={rec.server}__{rec.tool}, by={actor})"
        )
    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
        evidence.close()
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from bench.phase7 import run_cli_bench
    except ImportError as exc:
        print(f"Benchmark harness unavailable from working directory: {exc}", file=sys.stderr)
        return 1
    return run_cli_bench(args)


def _prompt_confirm(message: str) -> bool:
    if not sys.stdin.isatty():
        return False
    reply = input(f"{message} [y/N]: ").strip().lower()
    return reply in ("y", "yes")


def _cmd_import_claude_desktop(args: argparse.Namespace) -> int:
    src = args.input if args.input is not None else default_claude_desktop_config_path()
    try:
        res = import_claude_desktop(
            src,
            out_gateway_path=args.out_config,
            out_policy_path=args.out_policy,
            db_path=args.db,
            apply_replacement=bool(args.apply),
            yes=bool(args.yes),
            confirm_fn=_prompt_confirm,
        )
    except (FileNotFoundError, ValueError, ConfigError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1

    print(f"Imported {len(res.discovered_servers)} server(s): {', '.join(res.discovered_servers)}")
    print(f"Generated gateway config: {res.gateway_config_path}")
    if res.policy_path is not None:
        print(f"Policy config:            {res.policy_path}")
    if res.backup_path is not None:
        print(f"Backup saved:             {res.backup_path}")
    print("Replacement Claude Desktop entry:")
    print(json.dumps(res.replacement_entry, indent=2))
    if args.apply and not res.desktop_modified:
        print(
            "Confirmation required to modify source file; pass --yes or confirm interactively.",
            file=sys.stderr,
        )
        return 1
    return 0


def _cmd_creds(args: argparse.Namespace) -> int:
    kek_env = "MCPGW_KEK"
    default_key_id = "kek-v1"
    if args.config is not None:
        try:
            cfg = load_config(args.config)
            if cfg.credentials is not None:
                kek_env = cfg.credentials.kek_env
                default_key_id = cfg.credentials.default_key_id
        except ConfigError:
            pass
    try:
        db_target: str | Path = _resolve_db_path(args.db, args.config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    store = CredentialStore(
        db_target,
        kms=resolve_default_kms(kek_env=kek_env, default_key_id=default_key_id),
        default_key_id=default_key_id,
    )
    try:
        if args.creds_command == "set":
            val = os.environ.get(args.value_env) if args.value_env else args.value
            if not val:
                print("Error: --value or non-empty --value-env is required", file=sys.stderr)
                return 1
            meta = store.put_static_header(
                args.cred_id,
                header_name=args.header,
                header_value=val,
            )
            print(f"Stored encrypted credential '{meta.id}' (key_id={meta.key_id})")
            return 0
        if args.creds_command == "list":
            for item in store.list_metadata():
                print(
                    f"{item.id}\ttype={item.type}\tkey_id={item.key_id}\trotated_at={item.rotated_at}"
                )
            return 0
        if args.creds_command == "rotate-kek":
            new_raw = os.environ.get(args.new_kek_env) if args.new_kek_env else None
            count = store.rotate_kek(args.key_id, new_raw)
            print(f"Rotated KEK to '{args.key_id}' across {count} credential(s)")
            return 0
    finally:
        store.close()
    return 2


def main(argv: list[str] | None = None) -> int:
    """Run the mcpgw CLI and return an exit status code."""
    _load_dotenv(Path.cwd() / ".env")
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(level=args.log_level)

    if args.command == "validate-config":
        return _cmd_validate_config(args.config)
    if args.command == "serve":
        cfg_dir = args.config.resolve().parent
        _load_dotenv(cfg_dir / ".env")
        _load_dotenv(cfg_dir.parent / ".env")
        return _cmd_serve(
            transport=args.transport,
            config_path=args.config,
            host=args.host,
            port=args.port,
        )
    if args.command == "keys":
        if args.keys_command == "new-apikey":
            return _cmd_new_apikey(args.identity)
        if args.keys_command == "init":
            return _cmd_keys_init(
                priv_path=args.priv,
                pub_path=args.pub,
                key_id=args.key_id,
                passphrase=args.passphrase,
                passphrase_env=args.passphrase_env,
                force=args.force,
            )
    if args.command == "policy" and args.policy_command == "check":
        return _cmd_policy_check(args.opt_path or args.path)
    if args.command == "evidence":
        if args.evidence_command == "verify":
            return _cmd_evidence_verify(args.db, args.config, args.pubkey)
        if args.evidence_command == "tail":
            return _cmd_evidence_tail(args.db, args.config, args.limit, args.follow)
        if args.evidence_command == "export":
            return _cmd_evidence_export(
                db=args.db,
                config=args.config,
                out_path=args.out,
                after_seq=args.after_seq,
                include_checkpoints=args.include_checkpoints,
            )
    if args.command == "pins":
        if args.pins_command == "list":
            return _cmd_pins_list(args.db, args.config, args.status)
        if args.pins_command == "diff":
            return _cmd_pins_diff(args.tool, args.db, args.config)
        if args.pins_command == "approve":
            return _cmd_pins_decide(
                args.tool,
                approve=True,
                actor=args.actor,
                db=args.db,
                config=args.config,
            )
        if args.pins_command == "reject":
            return _cmd_pins_decide(
                args.tool,
                approve=False,
                actor=args.actor,
                db=args.db,
                config=args.config,
            )
    if args.command == "approvals":
        if args.approvals_command == "list":
            return _cmd_approvals_list(args.db, args.config, args.status)
        if args.approvals_command == "approve":
            return _cmd_approvals_decide(
                args.id,
                approve=True,
                scope=args.scope,
                actor=args.actor,
                ttl=args.ttl,
                db=args.db,
                config=args.config,
            )
        if args.approvals_command == "deny":
            return _cmd_approvals_decide(
                args.id,
                approve=False,
                scope="call",
                actor=args.actor,
                ttl=None,
                db=args.db,
                config=args.config,
            )

    if args.command == "bench":
        return _cmd_bench(args)
    if args.command == "import" and args.import_command == "claude-desktop":
        return _cmd_import_claude_desktop(args)
    if args.command == "creds":
        return _cmd_creds(args)

    parser.error(f"Unknown command: {args.command}")
    return 2
