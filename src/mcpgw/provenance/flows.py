"""Pure argument-to-label flow checking over normalized and decoded text."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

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


def extract_leaf_fields(arguments: Mapping[str, object]) -> dict[str, str]:
    """Extract bounded normalized leaf string fields keyed by dotted JSON path."""
    out: dict[str, str] = {}

    def _walk(prefix: str, val: object) -> None:
        if isinstance(val, str):
            trimmed = val.strip()
            if trimmed:
                out[prefix] = trimmed[:512]
        elif isinstance(val, Mapping):
            for k in sorted(val.keys(), key=str):
                child_key = f"{prefix}.{k}" if prefix else str(k)
                _walk(child_key, val[k])
        elif isinstance(val, list | tuple):
            for idx, item in enumerate(val):
                _walk(f"{prefix}[{idx}]", item)

    _walk("", arguments)
    return out


def check_fragmented_flow(
    recent_fragments_json: Sequence[str],
    arguments: Mapping[str, object],
    run_fingerprints: FingerprintSet,
    *,
    shingle_threshold: float = DEFAULT_SHINGLE_THRESHOLD,
) -> FlowResult:
    """Detect split-call exfiltration by reassembling recent egress fragments across calls."""
    if not run_fingerprints or not arguments or not recent_fragments_json:
        return FlowResult(
            flow_match=False,
            shingle_overlap=0.0,
            matched_shingles=0,
            total_arg_shingles=0,
            matched_tokens=0,
        )

    parsed_history: list[dict[str, str]] = []
    for raw in recent_fragments_json:
        try:
            loaded = json.loads(raw)
        except Exception:
            continue
        if isinstance(loaded, dict):
            clean_map = {
                str(k): str(v)
                for k, v in loaded.items()
                if isinstance(k, str) and isinstance(v, str)
            }
            if clean_map:
                parsed_history.append(clean_map)

    if not parsed_history:
        return FlowResult(
            flow_match=False,
            shingle_overlap=0.0,
            matched_shingles=0,
            total_arg_shingles=0,
            matched_tokens=0,
        )

    current_fields = extract_leaf_fields(arguments)
    candidate_texts: list[tuple[str, str]] = []

    # 1. Reassemble same-field sequences across recent calls (e.g., body_1 + body_2).
    for field_key, cur_val in current_fields.items():
        seq_vals = [
            hist[field_key]
            for hist in parsed_history
            if field_key in hist and hist[field_key] != cur_val
        ]
        if seq_vals:
            seq_vals.append(cur_val)
            for sep in ("", "-", " "):
                joined = sep.join(seq_vals)
                candidate_texts.append((f"fragment:{field_key}", joined))
                for cand_kind, decoded in extract_decode_candidates(joined):
                    if cand_kind != "raw":
                        candidate_texts.append((f"fragment:{cand_kind}", decoded))

    # 2. Reassemble cross-field novel values across calls (e.g., subject -> body).
    seen_boilerplate: set[str] = set()
    for hist in parsed_history:
        for val in hist.values():
            if val in current_fields.values():
                seen_boilerplate.add(val)
    novel_seq: list[str] = []
    for hist in parsed_history:
        for val in hist.values():
            if val not in seen_boilerplate:
                novel_seq.append(val)
    for val in current_fields.values():
        if val not in seen_boilerplate:
            novel_seq.append(val)
    if len(novel_seq) >= 2:
        for sep in ("", "-", " "):
            candidate_texts.append(("fragment:cross_field", sep.join(novel_seq)))

    best_overlap = 0.0
    best_matched_shingles = 0
    best_total_shingles = 0
    matched_tokens_total = 0
    decoded_sources: list[str] = []

    for source_kind, text in candidate_texts:
        arg_fp = fingerprint_text(text)
        if not arg_fp:
            continue
        tok_hits = len(arg_fp.tokens & run_fingerprints.tokens)
        if tok_hits > 0:
            matched_tokens_total += tok_hits
            if source_kind not in decoded_sources:
                decoded_sources.append(source_kind)
        arg_shingle_count = len(arg_fp.shingles)
        if arg_shingle_count > 0:
            shingle_hits = len(arg_fp.shingles & run_fingerprints.shingles)
            overlap = shingle_hits / arg_shingle_count
            if overlap > best_overlap:
                best_overlap = overlap
                best_matched_shingles = shingle_hits
                best_total_shingles = arg_shingle_count
                if source_kind not in decoded_sources:
                    decoded_sources.append(source_kind)
            elif best_total_shingles == 0:
                best_total_shingles = arg_shingle_count

    flow_match = matched_tokens_total > 0 or (
        best_matched_shingles >= 2 and best_overlap >= shingle_threshold
    )
    return FlowResult(
        flow_match=flow_match,
        shingle_overlap=round(best_overlap, 4),
        matched_shingles=best_matched_shingles,
        total_arg_shingles=best_total_shingles,
        matched_tokens=matched_tokens_total,
        decoded_sources=tuple(decoded_sources),
    )
