"""Tool namespacing and reverse mapping for upstream aggregation."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from mcp import types

_ILLEGAL_CHARS = re.compile(r"[^A-Za-z0-9_-]")


class DuplicateExposedNameError(ValueError):
    """Raised when two upstream tools map to the same exposed tool name."""

    def __init__(
        self,
        exposed: str,
        first: tuple[str, str],
        second: tuple[str, str],
    ) -> None:
        self.exposed = exposed
        self.first = first
        self.second = second
        super().__init__(
            f"Duplicate exposed tool name '{exposed}': "
            f"{first[0]}.{first[1]} collides with {second[0]}.{second[1]}"
        )


def expose_name(alias: str, tool: str) -> str:
    """Compute the deterministic <=64-char exposed name for an upstream tool."""
    sanitized_tool = _ILLEGAL_CHARS.sub("_", tool)
    raw = f"{alias}__{sanitized_tool}"
    if len(raw) <= 64:
        return raw
    digest = hashlib.sha1(f"{alias}__{tool}".encode()).hexdigest()[:8]
    return raw[:55] + "_" + digest


@dataclass(frozen=True)
class ToolCatalog:
    """Merged, namespaced tool catalog and reverse lookup map."""

    tools: tuple[types.Tool, ...]
    reverse_map: dict[str, tuple[str, str]]

    def resolve(self, exposed_name: str) -> tuple[str, str] | None:
        """Resolve an exposed tool name to ``(alias, original_tool)``."""
        return self.reverse_map.get(exposed_name)


def build_catalog(tools_by_alias: Mapping[str, Sequence[types.Tool]]) -> ToolCatalog:
    """Namespace tools from each upstream and verify no exposed names collide."""
    exposed_tools: list[types.Tool] = []
    reverse_map: dict[str, tuple[str, str]] = {}

    for alias in sorted(tools_by_alias):
        for tool in tools_by_alias[alias]:
            exposed = expose_name(alias, tool.name)
            origin = (alias, tool.name)
            if exposed in reverse_map:
                raise DuplicateExposedNameError(exposed, reverse_map[exposed], origin)
            reverse_map[exposed] = origin
            exposed_tools.append(tool.model_copy(update={"name": exposed}))

    return ToolCatalog(tools=tuple(exposed_tools), reverse_map=reverse_map)
