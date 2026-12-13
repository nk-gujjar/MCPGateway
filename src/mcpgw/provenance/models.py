"""Pure data structures for run-scoped data provenance."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from mcpgw.inspect.models import Severity

MAX_FINGERPRINTS_PER_RUN = 50_000
SHINGLE_SIZE = 12
MIN_HIGH_ENTROPY_LEN = 8
DEFAULT_SHINGLE_THRESHOLD = 0.2


@dataclass(frozen=True)
class FingerprintSet:
    """Immutable one-way fingerprint set (no raw text retained)."""

    shingles: frozenset[bytes] = field(default_factory=frozenset)
    tokens: frozenset[bytes] = field(default_factory=frozenset)

    def __len__(self) -> int:
        return len(self.shingles) + len(self.tokens)

    def __bool__(self) -> bool:
        return bool(self.shingles or self.tokens)

    def union(self, other: FingerprintSet) -> FingerprintSet:
        """Return combined shingles and tokens from both sets."""
        return FingerprintSet(
            shingles=self.shingles | other.shingles,
            tokens=self.tokens | other.tokens,
        )


@dataclass(frozen=True)
class FlowResult:
    """Pure outcome of checking sink arguments against run fingerprints."""

    flow_match: bool
    shingle_overlap: float
    matched_shingles: int
    total_arg_shingles: int
    matched_tokens: int
    decoded_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunProvenance:
    """Snapshot of active provenance state for one run."""

    run_id: str
    labels: frozenset[str] = field(default_factory=frozenset)
    fingerprints: FingerprintSet = field(default_factory=FingerprintSet)
    call_count: int = 0
    expired: bool = False


@dataclass(frozen=True)
class DeepFacts:
    """Provenance and inspection facts passed to deep policy evaluation."""

    run_labels: frozenset[str] = field(default_factory=frozenset)
    flow_match: bool = False
    flow_overlap: float = 0.0
    argument_severity: Severity | None = None
    definition_severity: Severity | None = None
    binding: Literal["strong", "medium", "weak", "none"] = "none"
