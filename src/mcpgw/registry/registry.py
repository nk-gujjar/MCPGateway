"""Upstream registry, concurrent tool catalog refresh, change detection, and health polling."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

from mcp import types

from mcpgw.registry.namespacing import DuplicateExposedNameError, ToolCatalog, build_catalog

logger = logging.getLogger("mcpgw.registry")


class UpstreamLike(Protocol):
    """Minimal upstream interface consumed by UpstreamRegistry."""

    alias: str
    timeout_s: float
    on_tools_changed: Callable[[], Awaitable[None] | None] | None

    async def start(self) -> None: ...
    async def list_tools(self) -> list[types.Tool]: ...
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult: ...
    async def close(self) -> None: ...


class UpstreamRegistry:
    """Maintains the merged namespaced tool catalog across configured upstreams."""

    def __init__(
        self,
        upstreams: Mapping[str, UpstreamLike],
        *,
        on_catalog_changed: Callable[[], Awaitable[None]] | None = None,
        on_tools_observed: Callable[[dict[str, list[types.Tool]]], Awaitable[bool]] | None = None,
        is_upstream_blocked: Callable[[str], bool] | None = None,
    ) -> None:
        self._upstreams: dict[str, UpstreamLike] = dict(upstreams)
        self._on_catalog_changed = on_catalog_changed
        self._on_tools_observed = on_tools_observed
        self._is_upstream_blocked = is_upstream_blocked
        self._catalog = ToolCatalog(tools=(), reverse_map={})
        self._known_reverse_map: dict[str, tuple[str, str]] = {}
        self._refresh_lock = asyncio.Lock()
        self._last_health: dict[str, bool] = {}

        for upstream in self._upstreams.values():
            upstream.on_tools_changed = self._handle_upstream_tools_changed

    @property
    def upstreams(self) -> dict[str, UpstreamLike]:
        """Return configured upstreams keyed by alias."""
        return dict(self._upstreams)

    @property
    def catalog(self) -> ToolCatalog:
        """Return the most recently merged ToolCatalog."""
        return self._catalog

    def resolve(self, exposed_name: str) -> tuple[str, str] | None:
        """Resolve an exposed tool name to ``(alias, original_tool)``."""
        found = self._catalog.resolve(exposed_name)
        if found is not None:
            return found
        return self._known_reverse_map.get(exposed_name)

    async def start_all(self) -> None:
        """Start all upstreams concurrently; failing upstreams are logged and skipped."""

        async def _start_one(alias: str, upstream: UpstreamLike) -> None:
            try:
                await upstream.start()
            except Exception as exc:
                logger.warning("Upstream '%s' failed to start and will be skipped: %s", alias, exc)

        await asyncio.gather(*(_start_one(alias, u) for alias, u in self._upstreams.items()))
        await self.refresh(notify_on_change=False)

    async def close_all(self) -> None:
        """Close all upstreams concurrently."""

        async def _close_one(alias: str, upstream: UpstreamLike) -> None:
            try:
                await upstream.close()
            except Exception as exc:
                logger.warning("Error closing upstream '%s': %s", alias, exc)

        await asyncio.gather(*(_close_one(alias, u) for alias, u in self._upstreams.items()))

    async def _check_upstream_healthy(self, alias: str, upstream: UpstreamLike) -> bool:
        if self._is_upstream_blocked is not None and self._is_upstream_blocked(alias):
            return False
        health_fn = getattr(upstream, "health", None)
        if health_fn is not None:
            try:
                status = await health_fn()
                return bool(getattr(status, "healthy", True))
            except Exception:
                return False
        return True

    async def poll_health(self) -> bool:
        """Check upstream health transitions; rebuild catalog and notify on changes."""
        changed_health = False
        for alias, upstream in self._upstreams.items():
            is_ok = await self._check_upstream_healthy(alias, upstream)
            prev = self._last_health.get(alias)
            if prev is None or prev != is_ok:
                self._last_health[alias] = is_ok
                if prev is not None:
                    changed_health = True
        if changed_health:
            return await self.refresh(notify_on_change=True)
        return False

    async def refresh(
        self,
        *,
        notify_on_change: bool = True,
        force_notify: bool = False,
    ) -> bool:
        """Concurrently list tools from healthy upstreams and rebuild the catalog."""
        async with self._refresh_lock:
            tools_by_alias: dict[str, list[types.Tool]] = {}

            async def _fetch_one(alias: str, upstream: UpstreamLike) -> None:
                is_ok = await self._check_upstream_healthy(alias, upstream)
                self._last_health[alias] = is_ok
                if not is_ok:
                    return
                try:
                    tools = await asyncio.wait_for(
                        upstream.list_tools(),
                        timeout=upstream.timeout_s,
                    )
                    tools_by_alias[alias] = list(tools)
                except DuplicateExposedNameError:
                    raise
                except Exception as exc:
                    logger.warning("Skipping upstream '%s' during tools/list: %s", alias, exc)

            await asyncio.gather(*(_fetch_one(alias, u) for alias, u in self._upstreams.items()))

            new_catalog = build_catalog(tools_by_alias)
            for exposed_name, target in new_catalog.reverse_map.items():
                self._known_reverse_map[exposed_name] = target
            observed_changed = False
            if self._on_tools_observed is not None:
                observed_changed = await self._on_tools_observed(tools_by_alias)
            changed = (new_catalog != self._catalog) or observed_changed
            self._catalog = new_catalog

        if ((changed and notify_on_change) or force_notify) and (
            self._on_catalog_changed is not None
        ):
            await self._on_catalog_changed()
        return changed

    async def _handle_upstream_tools_changed(self) -> None:
        """Refresh catalog when an upstream emits notifications/tools/list_changed."""
        try:
            await self.refresh(notify_on_change=True, force_notify=True)
        except Exception as exc:
            logger.exception("Failed refreshing catalog on upstream list_changed: %s", exc)
