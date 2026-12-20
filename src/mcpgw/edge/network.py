"""SSRF, DNS-rebinding, and upstream TLS verification/pinning controls."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mcpgw.edge.errors import UpstreamError

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_REDIRECT_STATUS_CODES = frozenset({307, 308})
SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-github-token",
        "private-token",
    }
)

ResolverFn = Callable[[str, int], list[str]]


class SSRFBlockedError(UpstreamError):
    """Raised when an upstream URL or resolved IP violates SSRF policy."""

    def __init__(self, message: str) -> None:
        super().__init__("error.ssrf_blocked", message)


class TlsPinMismatchError(UpstreamError):
    """Raised when an upstream TLS certificate fails SHA-256 pin verification."""

    def __init__(self, message: str) -> None:
        super().__init__("error.tls_pin_mismatch", message)


def normalize_tls_pin(raw_pin: str) -> str:
    """Normalize a ``sha256:<hex>`` or bare 64-hex pin string."""
    val = raw_pin.strip()
    if val.lower().startswith("sha256:"):
        val = val.split(":", 1)[1]
    lowered = val.lower()
    if len(lowered) != 64 or any(c not in "0123456789abcdef" for c in lowered):
        raise ValueError("tls_pin_sha256 must be 'sha256:<64 hex chars>' or 64 hex chars")
    return lowered


def default_resolve_ips(host: str, port: int) -> list[str]:
    """Resolve ``host:port`` into unique IP address strings using the OS resolver."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str):
            # Strip IPv6 zone ID if present (e.g., fe80::1%en0)
            clean = addr.split("%", 1)[0]
            if clean not in ips:
                ips.append(clean)
    return ips


def _is_blocked_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_networks: bool,
    allow_loopback_ip: bool,
) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        # Unwrap RFC 6052 well-known NAT64 (64:ff9b::/96) and IPv4-mapped addresses so
        # DNS64 networks can reach public IPv4 hosts while still blocking private/loopback/
        # link-local embedded IPv4 targets (e.g., 64:ff9b::a9fe:a9fe -> 169.254.169.254).
        if ip_obj.ipv4_mapped is not None:
            return _is_blocked_ip(
                ip_obj.ipv4_mapped,
                allow_private_networks=allow_private_networks,
                allow_loopback_ip=allow_loopback_ip,
            )
        if ip_obj in _NAT64_WELL_KNOWN_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_blocked_ip(
                embedded_v4,
                allow_private_networks=allow_private_networks,
                allow_loopback_ip=allow_loopback_ip,
            )
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_unspecified:
        return "unspecified"
    if ip_obj.is_loopback:
        if not allow_loopback_ip and not allow_private_networks:
            return "loopback"
        return None
    if ip_obj.is_link_local and not allow_private_networks:
        return "link_local"
    if ip_obj.is_private and not allow_private_networks:
        return "private_network"
    if ip_obj.is_reserved and not allow_private_networks:
        return "reserved"
    return None


def validate_upstream_url(
    url: str,
    *,
    ssrf_protection: bool = True,
    allow_private_networks: bool = False,
    allow_loopback: bool | None = None,
    resolver: ResolverFn | None = None,
) -> list[str]:
    """Validate URL scheme, host, and resolved IPs against SSRF and DNS-rebinding rules."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported upstream URL scheme '{parsed.scheme}'")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError("Upstream URL is missing a hostname")

    if not ssrf_protection:
        return []

    port = parsed.port or (443 if scheme == "https" else 80)
    is_literal_loopback_host = host in _LOOPBACK_HOSTS
    # Only allow loopback IPs when explicitly permitted OR when configured as literal loopback
    # (preventing external hostnames like evil.example from DNS-rebinding to 127.0.0.1).
    effective_allow_loopback = (
        allow_loopback if allow_loopback is not None else is_literal_loopback_host
    )

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        reason = _is_blocked_ip(
            literal_ip,
            allow_private_networks=allow_private_networks,
            allow_loopback_ip=effective_allow_loopback,
        )
        if reason is not None:
            raise SSRFBlockedError(f"Blocked upstream IP '{host}' ({reason})")
        return [str(literal_ip)]

    resolve_fn = resolver or default_resolve_ips
    try:
        resolved_ips = resolve_fn(host, port)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for upstream '{host}': {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"DNS resolution returned no addresses for '{host}'")

    for raw_ip in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid IP '{raw_ip}' resolved for '{host}'") from exc
        # External hostnames must NEVER resolve to loopback unless allow_private_networks or
        # allow_loopback=True is explicitly configured.
        host_loopback_allowed = allow_loopback is True or (
            allow_loopback is None and is_literal_loopback_host
        )
        reason = _is_blocked_ip(
            ip_obj,
            allow_private_networks=allow_private_networks,
            allow_loopback_ip=host_loopback_allowed,
        )
        if reason is not None:
            raise SSRFBlockedError(
                f"DNS rebinding / SSRF blocked: '{host}' resolved to {raw_ip} ({reason})"
            )
    return resolved_ips


def verify_peer_cert_pin(der_cert: bytes, expected_pin_hex: str) -> None:
    """Verify a leaf X.509 DER certificate or its SPKI matches ``expected_pin_hex``."""
    leaf_sha = hashlib.sha256(der_cert).hexdigest().lower()
    if leaf_sha == expected_pin_hex:
        return
    try:
        cert = x509.load_der_x509_certificate(der_cert)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        spki_sha = hashlib.sha256(spki_der).hexdigest().lower()
        if spki_sha == expected_pin_hex:
            return
    except Exception:
        pass
    raise TlsPinMismatchError(f"Upstream TLS certificate pin mismatch (got leaf sha256:{leaf_sha})")


def build_upstream_ssl_context(
    *,
    verify_tls: bool = True,
    ca_bundle_path: str | None = None,
) -> ssl.SSLContext | bool:
    """Construct SSL verification setting for ``httpx2.AsyncClient``."""
    if not verify_tls:
        return False
    if ca_bundle_path:
        return ssl.create_default_context(cafile=ca_bundle_path)
    return True


class PinnedAsyncHTTPTransport(httpx2.AsyncHTTPTransport):
    """``httpx2.AsyncHTTPTransport`` verifying peer TLS cert/SPKI SHA-256 pins."""

    def __init__(self, *, tls_pin_sha256: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._expected_pin = normalize_tls_pin(tls_pin_sha256)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        response = await super().handle_async_request(request)
        if request.url.scheme == "https":
            stream = response.extensions.get("network_stream")
            ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
            der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            if not isinstance(der_cert, (bytes, bytearray)) or not der_cert:
                await response.aclose()
                raise TlsPinMismatchError("Unable to inspect peer TLS certificate for pinning")
            try:
                verify_peer_cert_pin(bytes(der_cert), self._expected_pin)
            except TlsPinMismatchError:
                await response.aclose()
                raise
        return response


def _url_origin(url: httpx2.URL) -> tuple[str, str, int]:
    scheme = url.scheme.lower()
    host = (url.host or "").lower()
    port = url.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


class SameOriginRedirectTransport(httpx2.AsyncBaseTransport):
    """Follow method-preserving 307/308 redirects only within the same origin + SSRF check."""

    def __init__(
        self,
        inner: httpx2.AsyncBaseTransport,
        *,
        validate_url: Callable[[str], Any],
        max_redirects: int = 3,
    ) -> None:
        self._inner = inner
        self._validate_url = validate_url
        self._max_redirects = max(0, max_redirects)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body: bytes | None = None
        if self._max_redirects > 0 and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            body = await request.aread()
        current_req = request
        hops = 0
        while True:
            response = await self._inner.handle_async_request(current_req)
            if response.status_code not in _REDIRECT_STATUS_CODES or hops >= self._max_redirects:
                return response
            location = response.headers.get("location")
            if not location:
                return response
            next_url = current_req.url.join(location)
            if _url_origin(next_url) != _url_origin(current_req.url):
                await response.aclose()
                raise SSRFBlockedError(
                    f"Blocked cross-origin redirect from '{current_req.url.host}' "
                    f"to '{next_url.host}'"
                )
            try:
                self._validate_url(str(next_url))
            except Exception:
                await response.aclose()
                raise
            await response.aclose()
            hops += 1
            fwd_headers = httpx2.Headers(current_req.headers)
            fwd_headers.pop("host", None)
            if body is not None:
                current_req = httpx2.Request(
                    method=current_req.method,
                    url=next_url,
                    headers=fwd_headers,
                    content=body,
                    extensions=dict(current_req.extensions),
                )
            else:
                current_req = httpx2.Request(
                    method=current_req.method,
                    url=next_url,
                    headers=fwd_headers,
                    extensions=dict(current_req.extensions),
                )

    async def aclose(self) -> None:
        """Close the wrapped inner transport."""
        await self._inner.aclose()
