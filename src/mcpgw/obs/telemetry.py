"""OpenTelemetry tracing and metrics manager for mcpgw."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
)
from opentelemetry.trace import Span, Status, StatusCode

from mcpgw.obs.sanitize import sanitize_attributes, scrub_telemetry_text


class TelemetryManager:
    """Owns dedicated OpenTelemetry TracerProvider and MeterProvider for one gateway."""

    def __init__(
        self,
        *,
        service_name: str = "mcpgw",
        enabled: bool = True,
        span_exporter: SpanExporter | None = None,
        metric_reader: MetricReader | None = None,
        batch_spans: bool = False,
    ) -> None:
        self.enabled = enabled
        resource = Resource.create({"service.name": service_name})

        self._tracer_provider = TracerProvider(resource=resource)
        if enabled and span_exporter is not None:
            processor = (
                BatchSpanProcessor(span_exporter)
                if batch_spans
                else SimpleSpanProcessor(span_exporter)
            )
            self._tracer_provider.add_span_processor(processor)

        readers: Sequence[MetricReader] = [metric_reader] if (enabled and metric_reader) else []
        self._meter_provider = MeterProvider(resource=resource, metric_readers=readers)

        self.tracer = self._tracer_provider.get_tracer("mcpgw.gateway", "0.6.0")
        self.meter = self._meter_provider.get_meter("mcpgw.gateway", "0.6.0")

        self.decisions_counter = self.meter.create_counter(
            "mcpgw.decisions",
            description="Count of gateway policy and enforcement decisions by outcome.",
        )
        self.gateway_latency_hist = self.meter.create_histogram(
            "mcpgw.gateway.latency_ms",
            unit="ms",
            description="Gateway-only request processing latency excluding upstream time.",
        )
        self.upstream_latency_hist = self.meter.create_histogram(
            "mcpgw.upstream.latency_ms",
            unit="ms",
            description="Upstream MCP call duration.",
        )
        self.inspector_hits_counter = self.meter.create_counter(
            "mcpgw.inspector.hits",
            description="Count of definition, argument, and result inspector findings.",
        )
        self.approval_wait_hist = self.meter.create_histogram(
            "mcpgw.approval.wait_ms",
            unit="ms",
            description="Time elapsed between approval creation and decided retry.",
        )
        self.tool_calls_counter = self.meter.create_counter(
            "mcpgw.tool.calls",
            description="Call volume partitioned by server alias and original tool name.",
        )
        self.errors_counter = self.meter.create_counter(
            "mcpgw.errors",
            description="Error count partitioned by origin.",
        )

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[Span | None]:
        """Context manager starting a sanitized OpenTelemetry span."""
        if not self.enabled:
            yield None
            return
        safe_attrs = sanitize_attributes(attributes or {})
        with self.tracer.start_as_current_span(name, attributes=safe_attrs) as span:
            yield span

    def set_span_attributes(self, span: Span | None, attrs: Mapping[str, Any]) -> None:
        """Attach sanitized attributes to an active span."""
        if span is None or not self.enabled:
            return
        for k, v in sanitize_attributes(attrs).items():
            span.set_attribute(k, v)

    def mark_error(self, span: Span | None, message: str) -> None:
        """Mark span error status with secret-scrubbed message."""
        if span is None or not self.enabled:
            return
        span.set_status(Status(StatusCode.ERROR, scrub_telemetry_text(message)[:256]))

    def record_decision(self, *, decision: str, reason: str, mode: str) -> None:
        if self.enabled:
            self.decisions_counter.add(
                1,
                sanitize_attributes({"decision": decision, "reason": reason, "mode": mode}),
            )

    def record_tool_call(self, *, server: str, tool: str) -> None:
        if self.enabled:
            self.tool_calls_counter.add(
                1,
                sanitize_attributes({"server": server, "tool": tool}),
            )

    def record_latencies(
        self,
        *,
        gateway_ms: float,
        upstream_ms: float | None,
        mode: str,
        decision: str,
        server: str | None = None,
        tool: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        self.gateway_latency_hist.record(
            round(max(0.0, gateway_ms), 4),
            sanitize_attributes({"mode": mode, "decision": decision}),
        )
        if upstream_ms is not None:
            self.upstream_latency_hist.record(
                round(max(0.0, upstream_ms), 4),
                sanitize_attributes({"server": server or "unknown", "tool": tool or "unknown"}),
            )

    def record_inspector_hit(self, *, inspector: str, rule_id: str, severity: str) -> None:
        if self.enabled:
            self.inspector_hits_counter.add(
                1,
                sanitize_attributes(
                    {"inspector": inspector, "rule_id": rule_id, "severity": severity}
                ),
            )

    def record_approval_wait(self, *, wait_ms: float, scope: str, outcome: str) -> None:
        if self.enabled:
            self.approval_wait_hist.record(
                round(max(0.0, wait_ms), 4),
                sanitize_attributes({"scope": scope, "outcome": outcome}),
            )

    def record_error(self, *, origin: str, code: str) -> None:
        if self.enabled:
            self.errors_counter.add(
                1,
                sanitize_attributes({"origin": origin, "code": code}),
            )

    def force_flush(self) -> None:
        """Flush buffered OTel spans and metrics."""
        self._tracer_provider.force_flush()
        self._meter_provider.force_flush()

    def shutdown(self) -> None:
        """Shut down OTel TracerProvider and MeterProvider cleanly."""
        self._tracer_provider.shutdown()
        self._meter_provider.shutdown()
