"""Claude Desktop (`claude_desktop_config.json`) config importer with safe backup."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from mcpgw.registry.config import load_config

_INVALID_ALIAS_CHARS = re.compile(r"[^a-z0-9_-]+")

_STARTER_POLICY_YAML = """version: 1
defaults:
  decision: deny
tags:
  "*.read_*": [read_only, idempotent]
  "*.list_*": [read_only, idempotent]
  "*.get_*": [read_only, idempotent]
  "*.write_*": [write]
  "*.delete_*": [destructive]
rules:
  - id: quarantine-poisoned-definitions
    match: { any: true }
    when: { definition_severity_gte: high }
    decision: quarantine
  - id: allow-read-tools
    match: { tag: read_only }
    decision: allow
  - id: ask-mutations
    match: { tag: write }
    decision: ask
  - id: ask-destructive
    match: { tag: destructive }
    decision: ask
"""


@dataclass(frozen=True)
class ClaudeImportResult:
    """Summary of a Claude Desktop config import run."""

    source_path: Path
    gateway_config_path: Path
    policy_path: Path | None
    discovered_servers: tuple[str, ...]
    replacement_entry: dict[str, Any]
    backup_path: Path | None
    desktop_modified: bool


def default_claude_desktop_config_path() -> Path:
    """Return the platform-standard path to ``claude_desktop_config.json``."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        return (
            Path.home()
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
    if sys_name == "Windows":
        appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(appdata) / "Claude" / "claude_desktop_config.json"
    return Path.home() / ".config" / "Claude" / "claude_desktop_config.json"


def _sanitize_alias(raw: str, seen: set[str]) -> str:
    clean = _INVALID_ALIAS_CHARS.sub("-", raw.strip().lower()).strip("-_")
    if not clean or not clean[0].isalnum():
        clean = f"srv-{clean}" if clean else "srv"
    base = clean[:28]
    candidate = base
    idx = 2
    while candidate in seen:
        candidate = f"{base[:25]}-{idx}"
        idx += 1
    seen.add(candidate)
    return candidate


def _is_already_mcpgw(entry: dict[str, Any]) -> bool:
    cmd = str(entry.get("command") or "")
    args = [str(a) for a in entry.get("args", [])]
    if cmd.endswith("mcpgw") or cmd.endswith("mcpgw.exe"):
        return True
    return "mcpgw" in args or "mcpgw.cli" in args


def import_claude_desktop(
    desktop_config_path: Path,
    *,
    out_gateway_path: Path,
    out_policy_path: Path | None = None,
    db_path: Path | None = None,
    apply_replacement: bool = False,
    yes: bool = False,
    confirm_fn: Callable[[str], bool] | None = None,
) -> ClaudeImportResult:
    """Import MCP servers from ``claude_desktop_config.json`` into ``gateway.yaml``."""
    if not desktop_config_path.is_file():
        raise FileNotFoundError(f"Claude Desktop config not found: {desktop_config_path}")

    raw_data = json.loads(desktop_config_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise ValueError("claude_desktop_config.json root must be a JSON object")

    mcp_servers = raw_data.get("mcpServers") or {}
    if not isinstance(mcp_servers, dict):
        raise ValueError("mcpServers must be a JSON object")

    seen_aliases: set[str] = set()
    discovered: list[str] = []
    server_entries: list[dict[str, Any]] = []

    for raw_name, spec in sorted(mcp_servers.items()):
        if not isinstance(spec, dict) or _is_already_mcpgw(spec):
            continue
        alias = _sanitize_alias(str(raw_name), seen_aliases)
        discovered.append(alias)
        url = spec.get("url")
        if isinstance(url, str) and url.strip():
            server_entries.append(
                {
                    "alias": alias,
                    "transport": "http",
                    "url": url.strip(),
                    "trust_tier": "medium",
                }
            )
            continue
        cmd = str(spec.get("command") or "").strip()
        if not cmd:
            continue
        args = [str(a) for a in (spec.get("args") or [])]
        env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}
        entry: dict[str, Any] = {
            "alias": alias,
            "transport": "stdio",
            "command": cmd,
            "args": args,
            "trust_tier": "medium",
        }
        if env:
            entry["env"] = env
        server_entries.append(entry)

    out_gw = out_gateway_path.resolve()
    out_gw.parent.mkdir(parents=True, exist_ok=True)
    resolved_policy = (
        out_policy_path.resolve() if out_policy_path is not None else out_gw.parent / "policy.yaml"
    )
    if not resolved_policy.exists():
        resolved_policy.write_text(_STARTER_POLICY_YAML, encoding="utf-8")

    resolved_db = db_path.resolve() if db_path is not None else out_gw.parent / "mcpgw.db"
    gw_dict: dict[str, Any] = {
        "version": 1,
        "mode": "enforce",
        "storage": {"url": f"sqlite:///{resolved_db}"},
        "policy_file": str(resolved_policy),
        "identities": [
            {
                "id": "local-dev",
                "groups": ["engineers"],
                "auth": {"type": "stdio_config"},
            }
        ],
        "pins": {"first_seen": "tofu", "quarantine_severity": "high"},
        "servers": server_entries,
    }
    out_gw.write_text(yaml.safe_dump(gw_dict, sort_keys=False), encoding="utf-8")
    load_config(out_gw)

    replacement_entry = {
        "mcpServers": {
            "mcpgw": {
                "command": sys.executable,
                "args": [
                    "-m",
                    "mcpgw.cli",
                    "serve",
                    "--transport",
                    "stdio",
                    "--config",
                    str(out_gw),
                ],
            }
        }
    }

    backup_path: Path | None = None
    modified = False
    if apply_replacement:
        should_apply = yes
        if not should_apply and confirm_fn is not None:
            should_apply = confirm_fn(
                f"Create backup and replace mcpServers in {desktop_config_path}?"
            )
        if should_apply:
            stamp = datetime.now(tz=UTC).strftime("%Y%m%d%H%M%S")
            backup_path = desktop_config_path.with_name(f"{desktop_config_path.name}.bak.{stamp}")
            shutil.copy2(desktop_config_path, backup_path)
            updated_desktop = dict(raw_data)
            updated_desktop["mcpServers"] = replacement_entry["mcpServers"]
            desktop_config_path.write_text(
                json.dumps(updated_desktop, indent=2) + "\n",
                encoding="utf-8",
            )
            modified = True

    return ClaudeImportResult(
        source_path=desktop_config_path,
        gateway_config_path=out_gw,
        policy_path=resolved_policy,
        discovered_servers=tuple(discovered),
        replacement_entry=replacement_entry,
        backup_path=backup_path,
        desktop_modified=modified,
    )
