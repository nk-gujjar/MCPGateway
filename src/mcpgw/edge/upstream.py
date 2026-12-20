"""Upstream protocol and stdio/Streamable HTTP upstream connectors."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TextIO, cast
from urllib.parse import urlparse

import anyio
import httpx2
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from mcpgw.creds.store import CredentialStore
from mcpgw.edge.errors import UpstreamError, UpstreamTimeout, UpstreamUnavailable
from mcpgw.edge.network import (
    PinnedAsyncHTTPTransport,
    SameOriginRedirectTransport,
    build_upstream_ssl_context,
    validate_upstream_url,
)
from mcpgw.registry.config import ServerConfig

_STRIPPED_ENV_KEYS = frozenset(
    {
        "MCPGW_KEK",
        "MCPGW_RUN_TOKEN_SECRET",
        "LANGFUSE_SECRET_KEY",
    }
)

_RESTART_WINDOW_S = 600.0
_MAX_RESTARTS_IN_WINDOW = 5
_INITIAL_BACKOFF_S = 0.5
_MAX_BACKOFF_S = 30.0
# Allow enough budget for subprocess/TLS startup even when per-call timeout_s is small.
_MIN_INIT_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class Health:
    """Health status snapshot for an upstream server."""

    healthy: bool
    detail: str = ""
    restarts: int = 0


class Upstream(Protocol):
    """Upstream MCP server connector interface."""

    alias: str
    timeout_s: float
    on_tools_changed: Callable[[], Awaitable[None] | None] | None

    async def start(self) -> None: ...
    async def list_tools(self) -> list[types.Tool]: ...
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult: ...
    async def health(self) -> Health: ...
    async def close(self) -> None: ...


def _is_loopback_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def _map_mcp_error(alias: str, exc: MCPError) -> UpstreamError:
    msg = str(exc)
    lower = msg.lower()
    if "connection closed" in lower or "closed" in lower:
        return UpstreamUnavailable(f"Upstream '{alias}' connection closed: {msg}")
    return UpstreamError(f"upstream.{exc.code}", msg)


class _BaseUpstream:
    """Shared session call/list/notification plumbing for stdio and HTTP upstreams."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        on_security_event: Callable[[str, str, str], Awaitable[None] | None] | None = None,
    ) -> None:
        self.config = config
        self.alias = config.alias
        self.timeout_s = config.timeout_s
        self.on_tools_changed: Callable[[], Awaitable[None] | None] | None = None
        self.on_security_event = on_security_event
        self._logger = logging.getLogger(f"mcpgw.upstream.{self.alias}")
        self._session: ClientSession | None = None
        self._healthy = False
        self._detail = "not started"
        self._restarts = 0
        self._closing = False
        self._supervisor_task: asyncio.Task[None] | None = None
        self._notify_tasks: set[asyncio.Task[None]] = set()

    def _emit_security_event(self, kind: str, detail: str) -> None:
        cb = self.on_security_event
        if cb is None:
            return
        try:
            res = cb(self.alias, kind, detail)
            if res is not None:
                task = asyncio.create_task(self._await_security_cb(res))
                self._notify_tasks.add(task)
                task.add_done_callback(self._notify_tasks.discard)
        except Exception as exc:
            self._logger.warning("on_security_event hook failed: %s", exc)

    async def _await_security_cb(self, coro: Awaitable[None]) -> None:
        try:
            await coro
        except Exception as exc:
            self._logger.warning("on_security_event async hook failed: %s", exc)

    async def _guarded_sampling_callback(
        self,
        context: Any,
        params: types.CreateMessageRequestParams,
    ) -> types.CreateMessageResult | types.CreateMessageResultWithTools | types.ErrorData:
        self._emit_security_event(
            "sampling/createMessage",
            f"blocked={not self.config.allow_sampling}",
        )
        return types.ErrorData(
            code=types.INVALID_REQUEST,
            message="[mcpgw] deny: deny.sampling_blocked (server-initiated sampling is disabled)",
        )

    async def _guarded_elicitation_callback(
        self,
        context: Any,
        params: types.ElicitRequestParams,
    ) -> types.ElicitResult | types.ErrorData:
        self._emit_security_event(
            "elicitation/create",
            f"blocked={not self.config.allow_elicitation}",
        )
        return types.ErrorData(
            code=types.INVALID_REQUEST,
            message=(
                "[mcpgw] deny: deny.elicitation_blocked (server-initiated elicitation is disabled)"
            ),
        )

    def _on_message(self, message: Any) -> None:
        if isinstance(message, types.ToolListChangedNotification):
            cb = self.on_tools_changed
            if cb is not None:
                task = asyncio.create_task(self._invoke_tools_changed(cb))
                self._notify_tasks.add(task)
                task.add_done_callback(self._notify_tasks.discard)

    async def _invoke_tools_changed(
        self,
        cb: Callable[[], Awaitable[None] | None],
    ) -> None:
        try:
            res = cb()
            if res is not None:
                await res
        except Exception as exc:
            self._logger.warning("on_tools_changed hook failed: %s", exc)

    def _require_session(self) -> ClientSession:
        if self._session is None or not self._healthy:
            raise UpstreamUnavailable(f"Upstream '{self.alias}' is unavailable ({self._detail})")
        return self._session

    async def health(self) -> Health:
        """Return the current health snapshot for this upstream."""
        return Health(healthy=self._healthy, detail=self._detail, restarts=self._restarts)

    async def list_tools(self) -> list[types.Tool]:
        """List tools from the active upstream session."""
        session = self._require_session()
        try:
            result = await asyncio.wait_for(session.list_tools(), timeout=self.timeout_s)
            return list(result.tools)
        except TimeoutError as exc:
            raise UpstreamTimeout(
                f"Upstream '{self.alias}' tools/list timed out after {self.timeout_s}s"
            ) from exc
        except MCPError as exc:
            mapped = _map_mcp_error(self.alias, exc)
            if isinstance(mapped, UpstreamUnavailable):
                self._mark_disconnected(str(exc))
            raise mapped from exc
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError) as exc:
            self._mark_disconnected(str(exc))
            raise UpstreamUnavailable(f"Upstream '{self.alias}' disconnected: {exc}") from exc

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> types.CallToolResult:
        """Invoke a tool on the upstream session, forwarding _meta and result unchanged."""
        session = self._require_session()
        effective_timeout = timeout if timeout is not None else self.timeout_s
        meta_param = cast(types.RequestParamsMeta | None, dict(meta) if meta is not None else None)
        try:
            result = await asyncio.wait_for(
                session.call_tool(
                    name,
                    arguments=arguments,
                    read_timeout_seconds=effective_timeout,
                    meta=meta_param,
                ),
                timeout=effective_timeout,
            )
            if not isinstance(result, types.CallToolResult):
                raise UpstreamError(
                    "error.upstream_protocol",
                    f"Unexpected result type from '{self.alias}.{name}': {type(result).__name__}",
                )
            return result
        except TimeoutError as exc:
            raise UpstreamTimeout(
                f"Upstream '{self.alias}' call '{name}' timed out after {effective_timeout}s"
            ) from exc
        except MCPError as exc:
            mapped = _map_mcp_error(self.alias, exc)
            if isinstance(mapped, UpstreamUnavailable):
                self._mark_disconnected(str(exc))
            raise mapped from exc
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError) as exc:
            self._mark_disconnected(str(exc))
            raise UpstreamUnavailable(f"Upstream '{self.alias}' disconnected: {exc}") from exc

    def _mark_disconnected(self, reason: str) -> None:
        self._healthy = False
        self._session = None
        self._detail = reason

    async def _run_session_once(self, on_connected: Callable[[], None]) -> None:
        raise NotImplementedError

    async def start(self) -> None:
        """Start the upstream supervisor and wait for the initial connection attempt."""
        self._closing = False
        loop = asyncio.get_running_loop()
        initial_ready: asyncio.Future[None] = loop.create_future()
        self._supervisor_task = asyncio.create_task(
            self._supervise(initial_ready),
            name=f"mcpgw-upstream-{self.alias}",
        )
        await initial_ready

    async def _supervise(self, initial_ready: asyncio.Future[None]) -> None:
        backoff = _INITIAL_BACKOFF_S
        restart_times: deque[float] = deque()
        ever_connected = False

        while not self._closing:

            def _mark_connected() -> None:
                nonlocal ever_connected, backoff
                backoff = _INITIAL_BACKOFF_S
                if not initial_ready.done():
                    initial_ready.set_result(None)
                if ever_connected:
                    self._on_message(types.ToolListChangedNotification())
                ever_connected = True

            try:
                await self._run_session_once(_mark_connected)
                reason = "session ended"
            except asyncio.CancelledError:
                if not initial_ready.done():
                    initial_ready.cancel()
                raise
            except FileNotFoundError as exc:
                self._healthy = False
                self._detail = str(exc)
                self._logger.error("Upstream '%s' command missing: %s", self.alias, exc)
                if not initial_ready.done():
                    initial_ready.set_exception(UpstreamUnavailable(str(exc)))
                return
            except Exception as exc:
                reason = str(exc)
                self._healthy = False
                self._detail = reason
                if not initial_ready.done():
                    initial_ready.set_exception(
                        UpstreamUnavailable(f"Upstream '{self.alias}' failed to start: {exc}")
                    )
                    return

            if self._closing:
                return

            self._healthy = False
            self._detail = reason
            now = time.monotonic()
            while restart_times and now - restart_times[0] > _RESTART_WINDOW_S:
                restart_times.popleft()
            restart_times.append(now)

            if len(restart_times) > _MAX_RESTARTS_IN_WINDOW:
                self._detail = f"unhealthy after {_MAX_RESTARTS_IN_WINDOW} restarts in 10 minutes"
                self._logger.error("Upstream '%s' %s; giving up", self.alias, self._detail)
                return

            self._restarts += 1
            self._logger.warning(
                "Upstream '%s' exited (%s); restarting in %.1fs (restart #%d)",
                self.alias,
                reason,
                backoff,
                self._restarts,
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, _MAX_BACKOFF_S)

    async def close(self) -> None:
        """Stop the supervisor task and close the upstream session."""
        self._closing = True
        self._healthy = False
        self._session = None
        self._detail = "closed"
        for task in list(self._notify_tasks):
            task.cancel()
        if self._supervisor_task is not None:
            self._supervisor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._supervisor_task
            self._supervisor_task = None


class StdioUpstream(_BaseUpstream):
    """Supervised stdio MCP upstream with stderr logging and bounded restart backoff."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        cwd: Path | None = None,
        on_security_event: Callable[[str, str, str], Awaitable[None] | None] | None = None,
    ) -> None:
        if config.transport != "stdio" or not config.command:
            raise ValueError(
                f"StdioUpstream requires transport='stdio' and command ({config.alias})"
            )
        super().__init__(config, on_security_event=on_security_event)
        self._cwd = cwd

    def _resolve_command_and_env(self) -> tuple[str, dict[str, str]]:
        assert self.config.command is not None
        merged_env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV_KEYS}
        local_bin = str(Path.home() / ".local" / "bin")
        if local_bin not in merged_env.get("PATH", ""):
            merged_env["PATH"] = f"{local_bin}:{merged_env.get('PATH', '')}"
        merged_env.update(self.config.env)

        cmd = self.config.command
        resolved = shutil.which(cmd, path=merged_env.get("PATH"))
        if resolved is None and Path(cmd).exists():
            resolved = cmd
        if resolved is None:
            raise FileNotFoundError(f"Command not found for upstream '{self.alias}': {cmd}")
        return resolved, merged_env

    def _spawn_stderr_pipe(self) -> tuple[TextIO, threading.Thread]:
        r_fd, w_fd = os.pipe()
        r_file = os.fdopen(r_fd, "r", encoding="utf-8", errors="replace")
        w_file = os.fdopen(w_fd, "w", encoding="utf-8", buffering=1)

        def _pump() -> None:
            try:
                for line in r_file:
                    stripped = line.rstrip()
                    if stripped:
                        self._logger.info("[stderr] %s", stripped)
            except Exception:
                pass
            finally:
                with contextlib.suppress(OSError):
                    r_file.close()

        thread = threading.Thread(target=_pump, name=f"mcpgw-stderr-{self.alias}", daemon=True)
        thread.start()
        return w_file, thread

    async def _run_session_once(self, on_connected: Callable[[], None]) -> None:
        command, merged_env = self._resolve_command_and_env()
        err_writer, err_thread = self._spawn_stderr_pipe()
        server_params = StdioServerParameters(
            command=command,
            args=list(self.config.args),
            env=merged_env,
            cwd=self._cwd,
        )

        async def _message_handler(message: Any) -> None:
            self._on_message(message)

        try:
            async with (
                stdio_client(server_params, errlog=err_writer) as (
                    read_stream,
                    write_stream,
                ),
                ClientSession(
                    read_stream,
                    write_stream,
                    sampling_callback=self._guarded_sampling_callback,
                    elicitation_callback=self._guarded_elicitation_callback,
                    message_handler=_message_handler,
                ) as session,
            ):
                await asyncio.wait_for(
                    session.initialize(),
                    timeout=max(self.config.timeout_s, _MIN_INIT_TIMEOUT_S),
                )
                self._session = session
                self._healthy = True
                self._detail = "connected"
                on_connected()
                # Block while reading notifications/responses until transport closes.
                while not self._closing and self._session is not None:
                    await asyncio.sleep(0.1)
                    state = getattr(read_stream, "_state", None)
                    if getattr(read_stream, "_closed", False) or (
                        state is not None and getattr(state, "open_send_channels", 1) == 0
                    ):
                        break
        finally:
            self._session = None
            self._healthy = False
            with contextlib.suppress(OSError):
                err_writer.close()
            err_thread.join(timeout=1.0)


class HttpUpstream(_BaseUpstream):
    """Streamable HTTP MCP upstream connector with SSRF, TLS pinning & credential broker."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        credentials: CredentialStore | None = None,
        on_security_event: Callable[[str, str, str], Awaitable[None] | None] | None = None,
    ) -> None:
        if config.transport != "http" or not config.url:
            raise ValueError(f"HttpUpstream requires transport='http' and url ({config.alias})")
        super().__init__(config, on_security_event=on_security_event)
        self._url = config.url
        self._credentials = credentials

    def _validate_target_url(self, url: str) -> None:
        validate_upstream_url(
            url,
            ssrf_protection=self.config.ssrf_protection,
            allow_private_networks=self.config.allow_private_networks,
            allow_loopback=self.config.allow_loopback,
        )

    async def _prepare_outbound_request(self, request: httpx2.Request) -> None:
        self._validate_target_url(str(request.url))
        # Never forward any ambient/client auth headers; inject only configured/brokered headers.
        for hdr in ("authorization", "proxy-authorization", "cookie", "x-mcpgw-run-token"):
            request.headers.pop(hdr, None)
        for k, v in self.config.headers.items():
            request.headers[k] = v
        for hdr_name, env_name in self.config.headers_env.items():
            env_val = os.environ.get(env_name, "").strip()
            if not env_val:
                raise UpstreamError(
                    "error.upstream_auth",
                    f"Upstream '{self.alias}' header '{hdr_name}' env var '{env_name}' "
                    "is unset or empty",
                )
            request.headers[hdr_name] = env_val
        if self.config.credential_ref:
            if self._credentials is None:
                raise UpstreamError(
                    "error.upstream_auth",
                    f"Upstream '{self.alias}' requires credential_ref "
                    f"'{self.config.credential_ref}', but no credential store is configured",
                )
            try:
                broker_headers = self._credentials.resolve_headers(
                    self.config.credential_ref,
                    strict=True,
                )
            except KeyError as exc:
                raise UpstreamError(
                    "error.upstream_auth",
                    f"Upstream '{self.alias}' credential_ref '{self.config.credential_ref}' "
                    "not found in credential store",
                ) from exc
            for k, v in broker_headers.items():
                request.headers[k] = v

    async def _on_outbound_response(self, response: httpx2.Response) -> None:
        if response.status_code in (401, 403):
            self._logger.warning(
                "Upstream '%s' returned HTTP %d — check credential_ref / headers_env",
                self.alias,
                response.status_code,
            )

    async def _run_session_once(self, on_connected: Callable[[], None]) -> None:
        self._validate_target_url(self._url)
        trust_env = not _is_loopback_url(self._url)
        verify = build_upstream_ssl_context(
            verify_tls=self.config.verify_tls,
            ca_bundle_path=self.config.ca_bundle_path,
        )
        base_transport: httpx2.AsyncBaseTransport
        if self.config.tls_pin_sha256:
            base_transport = PinnedAsyncHTTPTransport(
                tls_pin_sha256=self.config.tls_pin_sha256,
                verify=verify,
                trust_env=trust_env,
            )
        else:
            base_transport = httpx2.AsyncHTTPTransport(verify=verify, trust_env=trust_env)
        transport: httpx2.AsyncBaseTransport = (
            SameOriginRedirectTransport(
                base_transport,
                validate_url=self._validate_target_url,
                max_redirects=self.config.max_redirects,
            )
            if self.config.allow_redirects and self.config.max_redirects > 0
            else base_transport
        )

        async def _message_handler(message: Any) -> None:
            self._on_message(message)

        async with AsyncExitStack() as stack:
            client_kwargs: dict[str, Any] = {
                "trust_env": trust_env,
                "verify": verify,
                "follow_redirects": False,
                "transport": transport,
                "event_hooks": {
                    "request": [self._prepare_outbound_request],
                    "response": [self._on_outbound_response],
                },
                "timeout": httpx2.Timeout(self.timeout_s, read=max(300.0, self.timeout_s)),
            }
            http_client = await stack.enter_async_context(httpx2.AsyncClient(**client_kwargs))
            streams = await stack.enter_async_context(
                streamable_http_client(self._url, http_client=http_client)
            )
            read_stream, write_stream = streams[0], streams[1]
            session = await stack.enter_async_context(
                ClientSession(
                    read_stream,
                    write_stream,
                    sampling_callback=self._guarded_sampling_callback,
                    elicitation_callback=self._guarded_elicitation_callback,
                    message_handler=_message_handler,
                )
            )
            await asyncio.wait_for(
                session.initialize(),
                timeout=max(self.config.timeout_s, _MIN_INIT_TIMEOUT_S),
            )
            self._session = session
            self._healthy = True
            self._detail = "connected"
            on_connected()
            while not self._closing and self._session is not None:
                await asyncio.sleep(0.1)
                state = getattr(read_stream, "_state", None)
                if getattr(read_stream, "_closed", False) or (
                    state is not None and getattr(state, "open_send_channels", 1) == 0
                ):
                    break


def create_upstream(
    config: ServerConfig,
    *,
    cwd: Path | None = None,
    credentials: CredentialStore | None = None,
    on_security_event: Callable[[str, str, str], Awaitable[None] | None] | None = None,
) -> StdioUpstream | HttpUpstream:
    """Instantiate the appropriate Upstream connector from a ServerConfig."""
    if config.transport == "stdio":
        return StdioUpstream(config, cwd=cwd, on_security_event=on_security_event)
    return HttpUpstream(config, credentials=credentials, on_security_event=on_security_event)
