"""Batched async Langfuse OTLP exporter correlated by run_id with secret scrubbing."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any

import httpx

from mcpgw.obs.sanitize import sanitize_attributes, scrub_telemetry_text

logger = logging.getLogger("mcpgw.obs.langfuse")


def _epoch_ns(epoch_s: float) -> str:
    return str(max(0, int(round(epoch_s * 1_000_000_000))))


def _trace_id_for_run(run_id: str | None) -> str:
    if not run_id:
        return uuid.uuid4().hex
    # Deterministic 32-hex OTel traceId per run_id so every tool call in a run groups together.
    return uuid.uuid5(uuid.NAMESPACE_URL, f"mcpgw:run:{run_id}").hex


def _span_id_for_event(trace_id: str, seq: int) -> str:
    return hashlib.sha256(f"{trace_id}:{seq}".encode()).hexdigest()[:16]


def _otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    if isinstance(value, list | tuple):
        return {
            "key": key,
            "value": {
                "arrayValue": {
                    "values": [{"stringValue": str(item)} for item in value],
                }
            },
        }
    return {"key": key, "value": {"stringValue": str(value)}}


@dataclass(frozen=True)
class LangfuseSpanEvent:
    """Ordered sanitized span record queued for Langfuse OTLP batch ingestion."""

    seq: int
    trace_id: str
    span_id: str
    run_id: str | None
    identity: str
    name: str
    start_time_unix_nano: str
    end_time_unix_nano: str
    metadata: dict[str, Any]
    level: str = "DEFAULT"
    status_message: str | None = None


class LangfuseExporter:
    """Ordered batched HTTP OTLP/JSON exporter for Langfuse ``/api/public/otel/v1/traces``."""

    def __init__(
        self,
        *,
        host: str = "https://cloud.langfuse.com",
        public_key: str = "",
        secret_key: str = "",
        service_name: str = "mcpgw",
        batch_size: int = 20,
        timeout_s: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.host = host.rstrip("/")
        self.public_key = public_key
        self.secret_key = secret_key
        self.service_name = service_name
        self.batch_size = max(1, batch_size)
        self.timeout_s = timeout_s
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.AsyncClient(
                timeout=timeout_s,
                trust_env=False,
                auth=(public_key, secret_key) if public_key or secret_key else None,
            )
        )
        self._queue: deque[LangfuseSpanEvent] = deque()
        self._seq = 0
        self._lock = asyncio.Lock()

    async def record_call_span(
        self,
        *,
        run_id: str | None,
        identity: str,
        name: str,
        start_epoch_s: float,
        end_epoch_s: float,
        metadata: dict[str, Any],
        is_error: bool = False,
        status_message: str | None = None,
    ) -> int:
        """Enqueue a sanitized OTLP span ordered by sequence number; auto-flush on batch."""
        safe_meta = sanitize_attributes(metadata)
        safe_status = scrub_telemetry_text(status_message)[:256] if status_message else None
        trace_id = _trace_id_for_run(run_id)
        async with self._lock:
            self._seq += 1
            seq = self._seq
            self._queue.append(
                LangfuseSpanEvent(
                    seq=seq,
                    trace_id=trace_id,
                    span_id=_span_id_for_event(trace_id, seq),
                    run_id=scrub_telemetry_text(run_id) if run_id else None,
                    identity=scrub_telemetry_text(identity),
                    name=scrub_telemetry_text(name),
                    start_time_unix_nano=_epoch_ns(start_epoch_s),
                    end_time_unix_nano=_epoch_ns(max(end_epoch_s, start_epoch_s)),
                    metadata={**safe_meta, "seq": seq},
                    level="ERROR" if is_error else "DEFAULT",
                    status_message=safe_status,
                )
            )
            should_flush = len(self._queue) >= self.batch_size
        if should_flush:
            await self.flush()
        return seq

    def _build_batch_payload(self, items: list[LangfuseSpanEvent]) -> dict[str, Any]:
        spans: list[dict[str, Any]] = []
        for item in items:
            attrs: list[dict[str, Any]] = [
                _otlp_attr("langfuse.trace.name", "mcpgw.run"),
                _otlp_attr("langfuse.user.id", item.identity),
                _otlp_attr("langfuse.observation.level", item.level),
            ]
            if item.run_id:
                attrs.append(_otlp_attr("langfuse.session.id", item.run_id))
            if item.status_message:
                attrs.append(_otlp_attr("langfuse.observation.status_message", item.status_message))
            for k, v in item.metadata.items():
                attrs.append(_otlp_attr(f"mcpgw.{k}", v))

            status_obj: dict[str, Any] = {"code": 2 if item.level == "ERROR" else 1}
            if item.level == "ERROR" and item.status_message:
                status_obj["message"] = item.status_message

            spans.append(
                {
                    "traceId": item.trace_id,
                    "spanId": item.span_id,
                    "name": item.name,
                    "kind": 1,
                    "startTimeUnixNano": item.start_time_unix_nano,
                    "endTimeUnixNano": item.end_time_unix_nano,
                    "attributes": attrs,
                    "status": status_obj,
                }
            )
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            _otlp_attr("service.name", self.service_name),
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "mcpgw.gateway", "version": "0.6.0"},
                            "spans": spans,
                        }
                    ],
                }
            ]
        }

    async def flush(self) -> int:
        """Flush queued spans cleanly in FIFO order to `/api/public/otel/v1/traces`."""
        async with self._lock:
            if not self._queue:
                return 0
            drained: list[LangfuseSpanEvent] = []
            while self._queue:
                drained.append(self._queue.popleft())

        sent_count = 0
        url = f"{self.host}/api/public/otel/v1/traces"
        for i in range(0, len(drained), self.batch_size):
            chunk = drained[i : i + self.batch_size]
            payload = self._build_batch_payload(chunk)
            try:
                resp = await self._client.post(url, json=payload, timeout=self.timeout_s)
                if 200 <= resp.status_code < 300:
                    sent_count += len(chunk)
                else:
                    logger.warning("Langfuse export failed with status %d", resp.status_code)
            except Exception as exc:
                logger.warning("Langfuse export request failed: %s", exc)
        return sent_count

    async def close(self) -> None:
        """Flush remaining events and close the underlying HTTP client if owned."""
        await self.flush()
        if self._owns_client:
            await self._client.aclose()
