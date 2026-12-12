"""CLI commands for mcpgw (`serve`, `validate-config`, `keys`, `policy`, `evidence`)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

from mcpgw.edge.gateway import GatewayServer, _resolve_policy_path, _resolve_storage_path
from mcpgw.evidence.store import EvidenceStore, format_evidence_row
from mcpgw.identity.auth import generate_api_key
from mcpgw.policy.loader import PolicyError, load_policy
from mcpgw.registry.config import ConfigError, load_config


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

    keys_parser = subparsers.add_parser("keys", help="API key management commands")
    keys_sub = keys_parser.add_subparsers(dest="keys_command", required=True)
    new_key_parser = keys_sub.add_parser(
        "new-apikey",
        help="Generate a new API key and print its SHA-256 hash",
    )
    new_key_parser.add_argument("--identity", required=True, help="Identity ID for the key")

    policy_parser = subparsers.add_parser("policy", help="Policy validation commands")
    policy_sub = policy_parser.add_subparsers(dest="policy_command", required=True)
    policy_check = policy_sub.add_parser("check", help="Validate a policy YAML file")
    policy_check.add_argument("path", nargs="?", type=Path, help="Path to policy YAML file")
    policy_check.add_argument("--file", "--config", dest="opt_path", type=Path, help="Policy YAML")

    evidence_parser = subparsers.add_parser("evidence", help="Evidence chain commands")
    evidence_sub = evidence_parser.add_subparsers(dest="evidence_command", required=True)
    ev_verify = evidence_sub.add_parser("verify", help="Verify evidence hash chain")
    ev_verify.add_argument("--db", type=Path, default=None, help="Path to evidence SQLite DB")
    ev_verify.add_argument("--config", type=Path, default=None, help="Gateway config YAML")

    ev_tail = evidence_sub.add_parser("tail", help="Print recent evidence records")
    ev_tail.add_argument("--db", type=Path, default=None, help="Path to evidence SQLite DB")
    ev_tail.add_argument("--config", type=Path, default=None, help="Gateway config YAML")
    ev_tail.add_argument("-n", "--limit", type=int, default=20, help="Number of rows to print")
    ev_tail.add_argument("--follow", action="store_true", help="Follow new evidence rows")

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


def _cmd_evidence_verify(db: Path | None, config: Path | None) -> int:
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
        result = store.verify_chain()
    finally:
        store.close()

    if result.ok:
        print(f"Evidence chain OK ({result.checked_count} record(s) verified)")
        return 0

    print(
        f"Evidence chain FAILED at seq={result.first_bad_seq} "
        f"({len(result.issues)} issue(s) across {result.checked_count} record(s)):",
        file=sys.stderr,
    )
    for issue in result.issues:
        print(f"  seq={issue.seq} [{issue.kind}]: {issue.detail}", file=sys.stderr)
    return 1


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


def main(argv: list[str] | None = None) -> int:
    """Run the mcpgw CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(level=args.log_level)

    if args.command == "validate-config":
        return _cmd_validate_config(args.config)
    if args.command == "serve":
        return _cmd_serve(
            transport=args.transport,
            config_path=args.config,
            host=args.host,
            port=args.port,
        )
    if args.command == "keys" and args.keys_command == "new-apikey":
        return _cmd_new_apikey(args.identity)
    if args.command == "policy" and args.policy_command == "check":
        return _cmd_policy_check(args.opt_path or args.path)
    if args.command == "evidence":
        if args.evidence_command == "verify":
            return _cmd_evidence_verify(args.db, args.config)
        if args.evidence_command == "tail":
            return _cmd_evidence_tail(args.db, args.config, args.limit, args.follow)

    parser.error(f"Unknown command: {args.command}")
    return 2
