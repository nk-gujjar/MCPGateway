"""Pure argument-to-label flow checking over normalized and decoded text."""

from __future__ import annotations

from collections.abc import Mapping

from mcpgw.provenance.fingerprint import fingerprint_text
from mcpgw.provenance.models import (
    DEFAULT_SHINGLE_THRESHOLD,
    FingerprintSet,
    FlowResult,
)
from mcpgw.provenance.normalize import (
    extract_decode_candidates,
    flatten_arguments,
    iter_string_values,
)


def check_flow(
    arguments: Mapping[str, object],
    run_fingerprints: FingerprintSet,
    *,
    shingle_threshold: float = DEFAULT_SHINGLE_THRESHOLD,
) -> FlowResult:
    """Compare sink-call arguments against run fingerprints using normalization and decoding."""
    if not run_fingerprints or not arguments:
        return FlowResult(
            flow_match=False,
            shingle_overlap=0.0,
            matched_shingles=0,
            total_arg_shingles=0,
            matched_tokens=0,
        )

    flat = flatten_arguments(arguments)
    candidates: list[tuple[str, str]] = [("raw", flat)]
    for leaf in iter_string_values(arguments):
        candidates.extend(extract_decode_candidates(leaf))

    best_overlap = 0.0
    best_matched_shingles = 0
    best_total_shingles = 0
    matched_tokens_total = 0
    decoded_sources: list[str] = []

    for source_kind, text in candidates:
        arg_fp = fingerprint_text(text)
        if not arg_fp:
            continue
        tok_hits = len(arg_fp.tokens & run_fingerprints.tokens)
        if tok_hits > 0:
            matched_tokens_total += tok_hits
            if source_kind != "raw" and source_kind not in decoded_sources:
                decoded_sources.append(source_kind)

        arg_shingle_count = len(arg_fp.shingles)
        if arg_shingle_count > 0:
            shingle_hits = len(arg_fp.shingles & run_fingerprints.shingles)
            overlap = shingle_hits / arg_shingle_count
            if overlap > best_overlap:
                best_overlap = overlap
                best_matched_shingles = shingle_hits
                best_total_shingles = arg_shingle_count
                if source_kind != "raw" and source_kind not in decoded_sources:
                    decoded_sources.append(source_kind)
            elif best_total_shingles == 0:
                best_total_shingles = arg_shingle_count

    flow_match = matched_tokens_total > 0 or (
        best_matched_shingles >= 1 and best_overlap >= shingle_threshold
    )
    return FlowResult(
        flow_match=flow_match,
        shingle_overlap=round(best_overlap, 4),
        matched_shingles=best_matched_shingles,
        total_arg_shingles=best_total_shingles,
        matched_tokens=matched_tokens_total,
        decoded_sources=tuple(decoded_sources),
    )
