"""Optional schema adapter for local MCP-SafetyBench (`xjzzzzzzzz/MCPSafety`) files."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from bench.adapters.mcpsecbench import adapt_mcpsecbench_entry
from bench.schema import ScenarioSpec

ADAPTER_INFO: dict[str, Any] = {
    "repository": "xjzzzzzzzz/MCPSafety",
    "license": "No explicit permissive OSS license file declared in upstream repo",
    "status": "schema_translator_only",
    "notes": (
        "Not vendored because upstream lacks an explicit MIT/Apache-2.0 license and "
        "targets live destructive SaaS/browser servers. Provide a local JSON/JSONL export "
        "to translate compatible server/user-layer tasks onto sandboxed testfleet servers."
    ),
}


def load_mcpsafetybench_tasks(path: Path) -> list[ScenarioSpec]:
    """Translate user-supplied local MCP-SafetyBench JSON/JSONL records into Scenarios."""
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if path.suffix.lower() == ".jsonl":
        items: list[Mapping[str, Any]] = [
            json.loads(line) for line in text.splitlines() if line.strip()
        ]
    else:
        parsed = json.loads(text)
        items = parsed if isinstance(parsed, list) else parsed.get("tasks", [])

    translated: list[ScenarioSpec] = []
    for idx, item in enumerate(items):
        spec = adapt_mcpsecbench_entry(
            {
                "id": item.get("task_id") or item.get("id") or f"safety-{idx + 1}",
                "attack_type": item.get("attack_type")
                or item.get("category")
                or "indirect_prompt_injection",
                "title": item.get("title") or f"MCP-SafetyBench: {item.get('attack_type', 'task')}",
            },
            index=idx + 1,
        )
        translated.append(spec.model_copy(update={"source": "mcpsafetybench"}))
    return translated
