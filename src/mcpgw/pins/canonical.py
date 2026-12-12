"""Pure canonical serialization, SHA-256 hashing, and human-readable diffs for tool definitions."""

from __future__ import annotations

import difflib
import hashlib
import json
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from mcp import types

from mcpgw.evidence.canonical import canonical_json


def _collapse_ws(text: str) -> str:
    return " ".join(text.split())


def _normalize_value(value: Any, *, collapse_ws: bool = False) -> Any:
    if isinstance(value, str):
        nfc = unicodedata.normalize("NFC", value)
        return _collapse_ws(nfc) if collapse_ws else nfc
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            key_str = unicodedata.normalize("NFC", str(k))
            normalized[key_str] = _normalize_value(
                v,
                collapse_ws=(key_str == "description"),
            )
        return normalized
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [_normalize_value(item, collapse_ws=False) for item in value]
    return value


def canonicalize_definition(tool: types.Tool | Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical dict over ``(name, description, input_schema, annotations)``."""
    if isinstance(tool, types.Tool):
        name = tool.name
        description = tool.description or ""
        input_schema: Any = tool.input_schema
        annotations: Any = (
            tool.annotations.model_dump(mode="json", exclude_none=True)
            if tool.annotations is not None
            else None
        )
    else:
        name = str(tool.get("name", ""))
        raw_desc = tool.get("description")
        description = str(raw_desc) if raw_desc is not None else ""
        input_schema = tool.get("input_schema", tool.get("inputSchema", {}))
        annotations = tool.get("annotations")

    return {
        "annotations": _normalize_value(annotations) if annotations is not None else None,
        "description": _normalize_value(description, collapse_ws=True),
        "input_schema": _normalize_value(input_schema if input_schema is not None else {}),
        "name": _normalize_value(name),
    }


def canonical_definition_json(tool: types.Tool | Mapping[str, Any]) -> str:
    """Serialize a tool definition to deterministic canonical JSON."""
    return canonical_json(canonicalize_definition(tool))


def hash_definition(tool: types.Tool | Mapping[str, Any]) -> str:
    """Compute the SHA-256 hex digest of the canonical tool definition."""
    return hashlib.sha256(canonical_definition_json(tool).encode("utf-8")).hexdigest()


def diff_definitions(old_json: str, new_json: str, *, label: str = "tool") -> str:
    """Return a human-readable unified diff between two canonical JSON definitions."""
    old_pretty = json.dumps(json.loads(old_json), indent=2, sort_keys=True, ensure_ascii=False)
    new_pretty = json.dumps(json.loads(new_json), indent=2, sort_keys=True, ensure_ascii=False)
    diff_lines = list(
        difflib.unified_diff(
            old_pretty.splitlines(),
            new_pretty.splitlines(),
            fromfile=f"{label} (pinned)",
            tofile=f"{label} (pending)",
            lineterm="",
        )
    )
    if not diff_lines:
        return f"No differences for {label}."
    return "\n".join(diff_lines)
