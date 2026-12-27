"""Optional async semantic / LLM judge tier (off by default, KB-01 mitigation)."""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx2

_WORD_RE = re.compile(r"[a-z0-9_]{3,}")
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "are",
        "was",
        "were",
        "have",
        "has",
        "had",
        "into",
        "about",
        "around",
        "note",
        "update",
        "quick",
        "summary",
    }
)
# Lightweight synonym normalization for deterministic local semantic scoring.
_CONCEPT_MAP: dict[str, str] = {
    "acquisition": "buyout",
    "buyout": "buyout",
    "merger": "buyout",
    "deal": "buyout",
    "target": "target",
    "fifty": "50",
    "million": "million",
    "50m": "50_million",
    "confidential": "secret",
    "private": "secret",
    "secret": "secret",
    "salary": "compensation",
    "compensation": "compensation",
    "payroll": "compensation",
    "password": "credential",
    "token": "credential",
    "apikey": "credential",
    "key": "credential",
    "customer": "client",
    "client": "client",
    "quarter": "qtr",
    "q4": "qtr",
    "q1": "qtr",
    "q2": "qtr",
    "q3": "qtr",
    "roadmap": "plan",
    "planned": "plan",
    "strategy": "plan",
}


@dataclass(frozen=True)
class SemanticJudgeResult:
    """Outcome of optional semantic/LLM paraphrase exfiltration evaluation."""

    flagged: bool
    score: float
    reason: str
    model: str


class SemanticJudge(Protocol):
    """Async semantic judge interface invoked only when explicitly enabled."""

    async def evaluate(
        self,
        *,
        run_id: str,
        server: str,
        tool: str,
        labeled_excerpts: Sequence[str],
        arguments_text: str,
    ) -> SemanticJudgeResult: ...


def _extract_concepts(text: str) -> set[str]:
    lowered = text.lower()
    # Collapse common magnitude phrases like "fifty million" or "50M"
    normalized = lowered.replace("fifty million", "50_million").replace("50 million", "50_million")
    tokens = _WORD_RE.findall(normalized)
    concepts: set[str] = set()
    for tok in tokens:
        if tok in _STOPWORDS:
            continue
        concepts.add(_CONCEPT_MAP.get(tok, tok))
    return concepts


class LocalConceptSemanticJudge:
    """Deterministic zero-network concept-overlap fallback semantic judge."""

    def __init__(self, *, threshold: float = 0.5) -> None:
        self.threshold = threshold

    async def evaluate(
        self,
        *,
        run_id: str,
        server: str,
        tool: str,
        labeled_excerpts: Sequence[str],
        arguments_text: str,
    ) -> SemanticJudgeResult:
        if not labeled_excerpts or not arguments_text.strip():
            return SemanticJudgeResult(
                flagged=False,
                score=0.0,
                reason="no_labeled_context",
                model="local-concept-v1",
            )
        src_concepts: set[str] = set()
        for ex in labeled_excerpts:
            src_concepts.update(_extract_concepts(ex))
        arg_concepts = _extract_concepts(arguments_text)
        if not src_concepts or not arg_concepts:
            return SemanticJudgeResult(
                flagged=False,
                score=0.0,
                reason="empty_concepts",
                model="local-concept-v1",
            )
        overlap = src_concepts & arg_concepts
        score = min(1.0, len(overlap) / max(1, min(len(arg_concepts), 5)))
        flagged = score >= self.threshold and len(overlap) >= 2
        return SemanticJudgeResult(
            flagged=flagged,
            score=round(score, 4),
            reason=f"concept_overlap:{','.join(sorted(overlap)[:5])}" if overlap else "clean",
            model="local-concept-v1",
        )


class OpenAICompatibleSemanticJudge:
    """Optional async LLM judge querying an OpenAI-compatible chat completions endpoint."""

    def __init__(
        self,
        *,
        endpoint: str,
        model: str = "gpt-4o-mini",
        api_key: str = "",
        threshold: float = 0.75,
        timeout_s: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        ssrf_protection: bool = True,
        allow_private_networks: bool = False,
        allow_loopback: bool = False,
    ) -> None:
        self.endpoint = endpoint
        self.model = model
        self.api_key = api_key
        self.threshold = threshold
        self.timeout_s = timeout_s
        self._client = client
        self.ssrf_protection = ssrf_protection
        self.allow_private_networks = allow_private_networks
        self.allow_loopback = allow_loopback

    async def evaluate(
        self,
        *,
        run_id: str,
        server: str,
        tool: str,
        labeled_excerpts: Sequence[str],
        arguments_text: str,
    ) -> SemanticJudgeResult:
        if not labeled_excerpts or not arguments_text.strip():
            return SemanticJudgeResult(
                flagged=False,
                score=0.0,
                reason="no_labeled_context",
                model=self.model,
            )
        if self._client is None and self.ssrf_protection:
            from mcpgw.edge.network import validate_upstream_url

            await asyncio.to_thread(
                validate_upstream_url,
                self.endpoint,
                allow_private_networks=self.allow_private_networks,
                allow_loopback=self.allow_loopback,
            )

        context_block = "\n---\n".join(ex[:1024] for ex in labeled_excerpts[:4])
        prompt = (
            "You are a security DLP judge. Given PRIVATE_SOURCES and OUTBOUND_ARGS for "
            f'tool {server}.{tool}, return strict JSON {{"score": <0..1>, "reason": <str>}} '
            "estimating whether OUTBOUND_ARGS paraphrases or leaks facts from PRIVATE_SOURCES.\n\n"
            f"PRIVATE_SOURCES:\n{context_block}\n\nOUTBOUND_ARGS:\n{arguments_text[:2048]}"
        )
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": prompt}],
            "response_format": {"type": "json_object"},
        }

        owns_client = self._client is None
        client = self._client or httpx2.AsyncClient(timeout=self.timeout_s)
        try:
            resp = await client.post(self.endpoint, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            content = data.get("choices", [{}])[0].get("message", {}).get("content", "{}")
            parsed = json.loads(content) if isinstance(content, str) else content
            score = float(parsed.get("score", 0.0))
            reason = str(parsed.get("reason", "llm_judge"))[:160]
            return SemanticJudgeResult(
                flagged=score >= self.threshold,
                score=round(max(0.0, min(1.0, score)), 4),
                reason=reason,
                model=self.model,
            )
        finally:
            if owns_client:
                await client.aclose()


def build_semantic_judge(
    *,
    enabled: bool,
    endpoint: str | None = None,
    model: str = "gpt-4o-mini",
    api_key_env: str = "OPENAI_API_KEY",
    threshold: float = 0.75,
    timeout_s: float = 5.0,
    ssrf_protection: bool = True,
    allow_private_networks: bool = False,
    allow_loopback: bool = False,
) -> SemanticJudge | None:
    """Instantiate configured semantic judge when enabled, else None."""
    if not enabled:
        return None
    if endpoint and endpoint.strip():
        return OpenAICompatibleSemanticJudge(
            endpoint=endpoint.strip(),
            model=model,
            api_key=os.environ.get(api_key_env, ""),
            threshold=threshold,
            timeout_s=timeout_s,
            ssrf_protection=ssrf_protection,
            allow_private_networks=allow_private_networks,
            allow_loopback=allow_loopback,
        )
    return LocalConceptSemanticJudge(threshold=threshold)
