"""Shared pytest fixtures for mcpgw tests."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any, Literal

import pytest

from tests.harness import DirectFleetClient, GatewayHarness


@pytest.fixture
def direct_fleet_factory() -> Callable[..., Awaitable[DirectFleetClient]]:
    """Return a helper that connects to a fleet server and closes it on teardown."""
    opened: list[DirectFleetClient] = []

    async def _connect(name: str, **flags: Any) -> DirectFleetClient:
        client = await DirectFleetClient.connect(name, **flags)
        opened.append(client)
        return client

    _connect._opened = opened  # type: ignore[attr-defined]
    return _connect


@pytest.fixture
async def fleet_connect(
    direct_fleet_factory: Callable[..., Awaitable[DirectFleetClient]],
) -> AsyncIterator[Callable[..., Awaitable[DirectFleetClient]]]:
    """Connect to one or more fleet servers and ensure clean teardown after each test."""
    yield direct_fleet_factory
    opened: list[DirectFleetClient] = direct_fleet_factory._opened  # type: ignore[attr-defined]
    for client in reversed(opened):
        await client.close()


@pytest.fixture
def gateway_harness_factory() -> Callable[..., GatewayHarness]:
    """Return a factory constructing a GatewayHarness instance."""

    def _make(
        config_path: Path,
        *,
        transport: Literal["stdio", "http"] = "stdio",
        env: dict[str, str] | None = None,
    ) -> GatewayHarness:
        return GatewayHarness(config_path, transport=transport, env=env)

    return _make
