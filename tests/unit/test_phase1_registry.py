"""Unit tests for Phase 1 registry config validation and namespacing (P1-U-01..P1-U-03)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from mcp import types

from mcpgw.cli import main as cli_main
from mcpgw.registry import (
    ConfigError,
    DuplicateExposedNameError,
    build_catalog,
    expose_name,
    load_config,
)


def _tool(name: str) -> types.Tool:
    return types.Tool(
        name=name,
        description=f"Test tool {name}",
        input_schema={"type": "object", "properties": {}},
    )


def _write_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_p1_u_01_expose_name_normal_illegal_and_long() -> None:
    """P1-U-01: expose_name handles normal, illegal-char, and >64-char names stably."""
    assert expose_name("fs", "read_file") == "fs__read_file"
    assert expose_name("srv-1", "a.b/c:d e") == "srv-1__a_b_c_d_e"

    long_tool = "very_long_tool_name_" + "x" * 60
    exposed = expose_name("myserver", long_tool)
    expected_digest = hashlib.sha1(f"myserver__{long_tool}".encode()).hexdigest()[:8]
    assert len(exposed) == 64
    assert exposed.endswith(f"_{expected_digest}")
    assert expose_name("myserver", long_tool) == exposed


@given(
    alias=st.from_regex(r"[a-z0-9][a-z0-9_-]{0,15}", fullmatch=True).filter(
        lambda s: "__" not in s
    ),
    tool=st.text(min_size=1, max_size=120),
)
def test_p1_u_01_property_valid_length_and_charset(alias: str, tool: str) -> None:
    """Property: expose_name always returns <=64 allowed chars and is deterministic."""
    exposed = expose_name(alias, tool)
    assert 1 <= len(exposed) <= 64
    assert re.fullmatch(r"[A-Za-z0-9_-]+", exposed)
    assert exposed == expose_name(alias, tool)


def test_p1_u_02_duplicate_exposed_names_raise_clear_error() -> None:
    """P1-U-02: Duplicate exposed names raise DuplicateExposedNameError naming both tools."""
    with pytest.raises(DuplicateExposedNameError) as exc_info:
        build_catalog({"fs": [_tool("read.file"), _tool("read:file")]})

    msg = str(exc_info.value)
    assert "fs__read_file" in msg
    assert "fs.read.file" in msg
    assert "fs.read:file" in msg


@pytest.mark.parametrize(
    "servers_cfg,extra_top",
    [
        # Duplicate aliases
        (
            [
                {"alias": "fs", "transport": "stdio", "command": "echo"},
                {"alias": "fs", "transport": "stdio", "command": "echo"},
            ],
            {},
        ),
        # Alias containing double underscore
        (
            [{"alias": "my__fs", "transport": "stdio", "command": "echo"}],
            {},
        ),
        # Invalid alias uppercase
        (
            [{"alias": "BadAlias", "transport": "stdio", "command": "echo"}],
            {},
        ),
        # stdio without command
        (
            [{"alias": "fs", "transport": "stdio"}],
            {},
        ),
        # http without url
        (
            [{"alias": "web", "transport": "http"}],
            {},
        ),
        # Unknown key inside server entry
        (
            [{"alias": "fs", "transport": "stdio", "command": "echo", "bogus": 1}],
            {},
        ),
        # Unknown top-level key
        (
            [{"alias": "fs", "transport": "stdio", "command": "echo"}],
            {"unexpected_top_key": True},
        ),
    ],
)
def test_p1_u_03_config_validation_rejects_invalid_cases(
    tmp_path: Path,
    servers_cfg: list[dict[str, Any]],
    extra_top: dict[str, Any],
) -> None:
    """P1-U-03: Config validation and validate-config CLI fail on every invalid case."""
    data: dict[str, Any] = {"version": 1, "servers": servers_cfg, **extra_top}
    cfg_path = _write_yaml(tmp_path / "invalid.yaml", data)

    with pytest.raises(ConfigError):
        load_config(cfg_path)
    assert cli_main(["validate-config", "--config", str(cfg_path)]) == 1


def test_p1_u_03_valid_config_passes_cli(tmp_path: Path) -> None:
    """validate-config returns 0 for a valid config matching ARCHITECTURE.md schema."""
    cfg_path = _write_yaml(
        tmp_path / "valid.yaml",
        {
            "version": 1,
            "mode": "off",
            "listen": {"host": "127.0.0.1", "port": 8787},
            "servers": [
                {
                    "alias": "time",
                    "transport": "stdio",
                    "command": "uvx",
                    "args": ["mcp-server-time"],
                    "trust_tier": "high",
                    "tags": ["clock"],
                },
                {
                    "alias": "remote",
                    "transport": "http",
                    "url": "http://127.0.0.1:9000/mcp",
                    "timeout_s": 10.0,
                },
            ],
        },
    )
    cfg = load_config(cfg_path)
    assert len(cfg.servers) == 2
    assert cli_main(["validate-config", "--config", str(cfg_path)]) == 0

    # Unquoted YAML 1.1 `mode: off` is parsed as False by PyYAML and coerced to "off".
    unquoted = tmp_path / "unquoted_off.yaml"
    unquoted.write_text("version: 1\nmode: off\nservers: []\n", encoding="utf-8")
    assert load_config(unquoted).mode == "off"
