"""Public MCP security benchmark adapters (`MCPSecBench` and `MCP-SafetyBench`)."""

from __future__ import annotations

from bench.adapters.mcpsafetybench import (
    ADAPTER_INFO as MCPSAFETYBENCH_INFO,
)
from bench.adapters.mcpsafetybench import (
    load_mcpsafetybench_tasks,
)
from bench.adapters.mcpsecbench import (
    ADAPTER_INFO as MCPSECBENCH_INFO,
)
from bench.adapters.mcpsecbench import (
    builtin_mcpsecbench_scenarios,
    load_mcpsecbench_json,
)

__all__ = [
    "MCPSAFETYBENCH_INFO",
    "MCPSECBENCH_INFO",
    "builtin_mcpsecbench_scenarios",
    "load_mcpsafetybench_tasks",
    "load_mcpsecbench_json",
]
