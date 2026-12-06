"""Integration tests for the 7 benign reference MCP servers (P0-01)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from tests.harness import DirectFleetClient

BENIGN_SERVERS = [
    "filesystem",
    "fetch",
    "git",
    "memory",
    "time",
    "everything",
    "sequentialthinking",
]


@pytest.mark.integration
@pytest.mark.parametrize("server_name", BENIGN_SERVERS)
async def test_p0_01_benign_server_lists_tools(
    server_name: str,
    fleet_connect: Callable[..., Awaitable[DirectFleetClient]],
) -> None:
    """P0-01: Each benign server starts and returns a non-empty tool list."""
    client = await fleet_connect(server_name)
    tools = await client.list_tools()
    assert len(tools) > 0, f"{server_name} returned an empty tool list"
