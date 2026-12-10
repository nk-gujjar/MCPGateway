"""Typed errors raised by upstream connectors in mcpgw.edge."""

from __future__ import annotations


class UpstreamError(Exception):
    """Typed error returned or raised by an upstream MCP server."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


class UpstreamTimeout(UpstreamError):
    """Raised when an upstream request exceeds its configured timeout."""

    def __init__(self, message: str) -> None:
        super().__init__("error.upstream_timeout", message)


class UpstreamUnavailable(UpstreamError):
    """Raised when an upstream server is disconnected or unhealthy."""

    def __init__(self, message: str) -> None:
        super().__init__("error.upstream_unavailable", message)
