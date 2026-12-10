"""CLI commands for mcpgw (`serve`, `validate-config`)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from mcpgw.edge.gateway import GatewayServer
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

    return parser


def _cmd_validate_config(config_path: Path) -> int:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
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
    except ConfigError as exc:
        logging.getLogger("mcpgw.cli").error("%s", exc)
        return 1

    gateway = GatewayServer(cfg)
    try:
        if transport == "stdio":
            asyncio.run(gateway.serve_stdio())
        else:
            asyncio.run(gateway.serve_http(host=host, port=port))
    except KeyboardInterrupt:
        pass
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
    parser.error(f"Unknown command: {args.command}")
    return 2
