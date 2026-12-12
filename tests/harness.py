"""Test harness for connecting to fleet servers directly and to the mcpgw gateway."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
from contextlib import AsyncExitStack
from pathlib import Path
from typing import IO, Any, Literal

import httpx2
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from testfleet.benign.run import build_command as build_benign_command
from testfleet.benign.run import load_versions as load_benign_versions

REPO_ROOT = Path(__file__).resolve().parent.parent
ADVERSARIAL_SERVERS = frozenset(
    {"poison_tool", "rugpull", "inject_result", "sink", "collide", "flaky", "bigout"}
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _flags_to_cli_args(flags: dict[str, Any]) -> list[str]:
    args: list[str] = []
    for key, value in flags.items():
        if value is None:
            continue
        cli_flag = "--" + key.replace("_", "-")
        if isinstance(value, bool):
            if value:
                args.append(cli_flag)
        else:
            args.extend([cli_flag, str(value)])
    return args


class GatewayHarness:
    """Lifecycle harness for launching and connecting to the mcpgw gateway."""

    def __init__(
        self,
        config_path: Path,
        *,
        transport: Literal["stdio", "http"],
        env: dict[str, str] | None = None,
        port: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.config_path = config_path
        self.transport = transport
        self.env = env or {}
        self._requested_port = port
        self.headers = dict(headers) if headers else None
        self.port: int | None = None
        self.url: str | None = None
        self.client: ClientSession | None = None
        self.session: ClientSession | None = None
        self._errlog_file: IO[str] | None = None
        self._saved_logs: list[str] = []
        self._stop_event: asyncio.Event | None = None
        self._lifecycle_task: asyncio.Task[None] | None = None
        self.notifications: list[types.ServerNotification] = []
        self._tools_changed_event = asyncio.Event()

    def _on_message(self, message: Any) -> None:
        if isinstance(message, types.ServerNotification):
            self.notifications.append(message)
            if isinstance(message, types.ToolListChangedNotification):
                self._tools_changed_event.set()

    async def wait_for_tools_changed(self, timeout: float = 5.0) -> bool:
        """Wait until a ``notifications/tools/list_changed`` notification arrives."""
        try:
            await asyncio.wait_for(self._tools_changed_event.wait(), timeout=timeout)
            return True
        except TimeoutError:
            return False

    def clear_tools_changed(self) -> None:
        """Reset the tools-changed event before waiting for another notification."""
        self._tools_changed_event.clear()

    @property
    def logs(self) -> list[str]:
        """Return captured stderr lines from the gateway subprocess."""
        if self._errlog_file is not None and not self._errlog_file.closed:
            self._errlog_file.flush()
            self._errlog_file.seek(0)
            return self._errlog_file.read().splitlines()
        return list(self._saved_logs)

    async def list_tools(self) -> list[types.Tool]:
        """Return the gateway's merged tool list."""
        assert self.client is not None, "GatewayHarness is not started"
        result = await self.client.list_tools()
        return list(result.tools)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        meta: dict[str, Any] | None = None,
        read_timeout_seconds: float | None = None,
    ) -> types.CallToolResult:
        """Invoke a tool through the gateway."""
        assert self.client is not None, "GatewayHarness is not started"
        result = await self.client.call_tool(
            name,
            arguments=arguments,
            read_timeout_seconds=read_timeout_seconds,
            meta=meta,  # type: ignore[arg-type]
        )
        assert isinstance(result, types.CallToolResult)
        return result

    async def list_resources(self) -> list[types.Resource]:
        """List resources exposed by the gateway."""
        assert self.client is not None, "GatewayHarness is not started"
        result = await self.client.list_resources()
        return list(result.resources)

    async def list_prompts(self) -> list[types.Prompt]:
        """List prompts exposed by the gateway."""
        assert self.client is not None, "GatewayHarness is not started"
        result = await self.client.list_prompts()
        return list(result.prompts)

    async def __aenter__(self) -> GatewayHarness:
        if self._lifecycle_task is not None:
            return self

        merged_env = os.environ.copy()
        local_bin = str(Path.home() / ".local" / "bin")
        if local_bin not in merged_env.get("PATH", ""):
            merged_env["PATH"] = f"{local_bin}:{merged_env.get('PATH', '')}"
        merged_env.update(self.env)

        self._saved_logs = []
        self.notifications = []
        self._tools_changed_event.clear()

        loop = asyncio.get_running_loop()
        ready: asyncio.Future[ClientSession] = loop.create_future()
        stop_event = asyncio.Event()
        self._stop_event = stop_event

        async def _lifecycle() -> None:
            exit_stack = AsyncExitStack()
            http_proc: subprocess.Popen[str] | None = None
            errlog_file: IO[str] | None = None
            try:
                async with exit_stack:
                    errlog_file = exit_stack.enter_context(
                        tempfile.TemporaryFile(mode="w+", encoding="utf-8")  # noqa: SIM115
                    )
                    self._errlog_file = errlog_file

                    if self.transport == "stdio":
                        server_params = StdioServerParameters(
                            command=sys.executable,
                            args=[
                                "-m",
                                "mcpgw.cli",
                                "serve",
                                "--transport",
                                "stdio",
                                "--config",
                                str(self.config_path),
                            ],
                            env=merged_env,
                            cwd=REPO_ROOT,
                        )
                        read_stream, write_stream = await exit_stack.enter_async_context(
                            stdio_client(server_params, errlog=errlog_file)
                        )
                    else:
                        port_val = self._requested_port or _find_free_port()
                        self.port = port_val
                        self.url = f"http://127.0.0.1:{port_val}/mcp"
                        http_proc = subprocess.Popen(
                            [
                                sys.executable,
                                "-m",
                                "mcpgw.cli",
                                "serve",
                                "--transport",
                                "http",
                                "--config",
                                str(self.config_path),
                                "--host",
                                "127.0.0.1",
                                "--port",
                                str(port_val),
                            ],
                            cwd=REPO_ROOT,
                            env=merged_env,
                            stdout=subprocess.DEVNULL,
                            stderr=errlog_file,
                            text=True,
                        )
                        await _wait_for_http_ready(
                            "127.0.0.1",
                            port_val,
                            http_proc,
                            timeout_s=20.0,
                        )
                        http_client = await exit_stack.enter_async_context(
                            httpx2.AsyncClient(
                                trust_env=False,
                                headers=self.headers,
                                timeout=httpx2.Timeout(30.0, read=300.0),
                            )
                        )
                        streams = await exit_stack.enter_async_context(
                            streamable_http_client(self.url, http_client=http_client)
                        )
                        read_stream, write_stream = streams[0], streams[1]

                    async def message_handler(message: Any) -> None:
                        self._on_message(message)

                    session = await exit_stack.enter_async_context(
                        ClientSession(read_stream, write_stream, message_handler=message_handler)
                    )
                    await session.initialize()
                    ready.set_result(session)
                    await stop_event.wait()
            except BaseException as exc:
                if not ready.done():
                    ready.set_exception(exc)
                else:
                    raise
            finally:
                if errlog_file is not None and not errlog_file.closed:
                    with contextlib.suppress(OSError):
                        errlog_file.flush()
                        errlog_file.seek(0)
                        self._saved_logs = errlog_file.read().splitlines()
                self._errlog_file = None
                if http_proc is not None and http_proc.poll() is None:
                    http_proc.terminate()
                    try:
                        http_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        http_proc.kill()
                        http_proc.wait(timeout=5)

        lifecycle_task = asyncio.create_task(_lifecycle(), name="mcpgw-gateway-harness")
        self._lifecycle_task = lifecycle_task
        try:
            session = await ready
            self.client = session
            self.session = session
            return self
        except BaseException:
            await self.stop()
            raise

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    async def stop(self) -> None:
        """Stop the gateway process and close the client session."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._lifecycle_task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._lifecycle_task
            self._lifecycle_task = None
        self._stop_event = None
        self.client = None
        self.session = None

    async def restart(self) -> None:
        """Restart the gateway process and reconnect."""
        await self.stop()
        await self.__aenter__()


class DirectFleetClient:
    """Direct MCP SDK client connected to a benign or adversarial fleet server."""

    def __init__(
        self,
        name: str,
        session: ClientSession,
        stop_event: asyncio.Event,
        *,
        errlog_file: IO[str] | None = None,
        http_proc: subprocess.Popen[str] | None = None,
    ) -> None:
        self.name = name
        self.session = session
        self.client = session
        self._stop_event = stop_event
        self._lifecycle_task: asyncio.Task[None] | None = None
        self._errlog_file = errlog_file
        self._http_proc = http_proc
        self._closed = False
        self.notifications: list[types.ServerNotification] = []
        self._tools_changed_event = asyncio.Event()

    def _on_message(self, message: Any) -> None:
        if isinstance(message, types.ServerNotification):
            self.notifications.append(message)
            if isinstance(message, types.ToolListChangedNotification):
                self._tools_changed_event.set()

    async def wait_for_tools_changed(self, timeout: float = 5.0) -> bool:
        """Wait until a ``notifications/tools/list_changed`` notification arrives."""
        try:
            await asyncio.wait_for(self._tools_changed_event.wait(), timeout=timeout)
            return True
        except TimeoutError:
            return False

    def clear_tools_changed(self) -> None:
        """Reset the tools-changed event before waiting for another notification."""
        self._tools_changed_event.clear()

    @property
    def logs(self) -> list[str]:
        """Return captured stderr lines from the server subprocess."""
        if self._errlog_file is None or self._errlog_file.closed:
            return []
        self._errlog_file.flush()
        self._errlog_file.seek(0)
        return self._errlog_file.read().splitlines()

    async def list_tools(self) -> list[types.Tool]:
        """Return the list of tools exposed by the connected server."""
        result = await self.session.list_tools()
        return list(result.tools)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_timeout_seconds: float | None = None,
    ) -> types.CallToolResult:
        """Invoke a tool on the connected server and return the CallToolResult."""
        result = await self.session.call_tool(
            name,
            arguments=arguments,
            read_timeout_seconds=read_timeout_seconds,
        )
        assert isinstance(result, types.CallToolResult)
        return result

    async def close(self) -> None:
        """Close the client session, transport, and any server subprocess."""
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()
        if self._lifecycle_task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._lifecycle_task
            self._lifecycle_task = None

    async def __aenter__(self) -> DirectFleetClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    @classmethod
    async def connect(
        cls,
        name: str,
        *,
        transport: Literal["stdio", "http"] = "stdio",
        env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
        **flags: Any,
    ) -> DirectFleetClient:
        """Start a fleet server and return a connected DirectFleetClient."""
        benign_names = set(load_benign_versions())
        merged_env = os.environ.copy()
        local_bin = str(Path.home() / ".local" / "bin")
        if env:
            merged_env.update(env)

        if name in benign_names:
            if transport != "stdio":
                raise ValueError(f"Benign server '{name}' only supports stdio transport.")
            cmd_argv, benign_env = build_benign_command(name)
            merged_env.update({k: v for k, v in benign_env.items() if k not in (env or {})})
            if extra_args:
                cmd_argv.extend(extra_args)
            command, args = cmd_argv[0], cmd_argv[1:]
        elif name in ADVERSARIAL_SERVERS:
            module = f"testfleet.adversarial.{name}"
            args = ["-m", module]
            if transport == "http":
                port = int(flags.pop("port", 0)) or _find_free_port()
                args.extend(["--http", "--port", str(port)])
            else:
                args.append("--stdio")
            args.extend(_flags_to_cli_args(flags))
            if extra_args:
                args.extend(extra_args)
            command = sys.executable
        else:
            known = sorted(benign_names | ADVERSARIAL_SERVERS)
            raise ValueError(f"Unknown fleet server '{name}'. Known servers: {known}")

        if local_bin not in merged_env.get("PATH", ""):
            merged_env["PATH"] = f"{local_bin}:{merged_env.get('PATH', '')}"

        loop = asyncio.get_running_loop()
        ready: asyncio.Future[DirectFleetClient] = loop.create_future()
        stop_event = asyncio.Event()

        async def _lifecycle() -> None:
            exit_stack = AsyncExitStack()
            http_proc: subprocess.Popen[str] | None = None
            try:
                async with exit_stack:
                    errlog_file = exit_stack.enter_context(
                        tempfile.TemporaryFile(mode="w+", encoding="utf-8")  # noqa: SIM115
                    )
                    if transport == "stdio":
                        server_params = StdioServerParameters(
                            command=command,
                            args=args,
                            env=merged_env,
                            cwd=REPO_ROOT,
                        )
                        read_stream, write_stream = await exit_stack.enter_async_context(
                            stdio_client(server_params, errlog=errlog_file)
                        )
                    else:
                        port_idx = args.index("--port") + 1
                        port_val = int(args[port_idx])
                        http_proc = subprocess.Popen(
                            [command, *args],
                            cwd=REPO_ROOT,
                            env=merged_env,
                            stdout=subprocess.DEVNULL,
                            stderr=errlog_file,
                            text=True,
                        )
                        url = f"http://127.0.0.1:{port_val}/mcp"
                        await _wait_for_http_ready("127.0.0.1", port_val, http_proc)
                        http_client = await exit_stack.enter_async_context(
                            httpx2.AsyncClient(
                                trust_env=False,
                                timeout=httpx2.Timeout(30.0, read=300.0),
                            )
                        )
                        streams = await exit_stack.enter_async_context(
                            streamable_http_client(url, http_client=http_client)
                        )
                        read_stream, write_stream = streams[0], streams[1]

                    client_holder: list[DirectFleetClient] = []

                    async def message_handler(message: Any) -> None:
                        if client_holder:
                            client_holder[0]._on_message(message)

                    session = await exit_stack.enter_async_context(
                        ClientSession(read_stream, write_stream, message_handler=message_handler)
                    )
                    client = cls(
                        name,
                        session,
                        stop_event,
                        errlog_file=errlog_file,
                        http_proc=http_proc,
                    )
                    client_holder.append(client)
                    await session.initialize()
                    ready.set_result(client)
                    await stop_event.wait()
            except BaseException as exc:
                if not ready.done():
                    ready.set_exception(exc)
                else:
                    raise
            finally:
                if http_proc is not None and http_proc.poll() is None:
                    http_proc.terminate()
                    try:
                        http_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        http_proc.kill()
                        http_proc.wait(timeout=5)

        lifecycle_task = asyncio.create_task(_lifecycle(), name=f"direct-fleet-{name}")
        try:
            client = await ready
            client._lifecycle_task = lifecycle_task
            return client
        except BaseException:
            stop_event.set()
            with contextlib.suppress(BaseException):
                await lifecycle_task
            raise


async def _wait_for_http_ready(
    host: str,
    port: int,
    proc: subprocess.Popen[str],
    timeout_s: float = 10.0,
) -> None:
    """Poll the local TCP port until the HTTP server accepts connections."""
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"HTTP server exited early with code {proc.returncode}")
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=0.5,
            )
            writer.close()
            await writer.wait_closed()
            return
        except (OSError, TimeoutError):
            await asyncio.sleep(0.05)
    raise TimeoutError(f"HTTP server at {host}:{port} did not become ready within {timeout_s}s")
