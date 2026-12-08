"""Sole stdio MCP Client Hub for VeriAgent (ADR D1, D2, D9, D10).

Rules enforced:
- Loads server registry dynamically from `mcp_servers.json` (zero hard-coded tool lists).
- Lazy-starts isolated stdio MCP servers with workspace MCP `roots`.
- Performs `initialize` health-check and parses `tools/list` (`annotations` + `_meta.veriagent`).
- Namespaces every tool as `server.tool`.
- Enforces client-side timeout from `_meta.veriagent.timeout_s` with `notifications/cancelled`.
- Auto-restarts crashed servers at most `max_restarts = 2` times before recording `ToolRun(ERROR)`.
- Separates business errors (`CallToolResult.is_error == True`) from transport/JSON-RPC errors.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import time
from contextlib import AsyncExitStack, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from pydantic import BaseModel, Field

from veriagent.schemas import (
    AuditPhase,
    ExecutionError,
    ExecutionErrorType,
    ExecutionResult,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    new_execution_id,
    new_step_id,
)


class McpServerConfig(BaseModel):
    transport: str = "stdio"
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    phases: list[AuditPhase] | None = None
    enabled: bool = True
    description: str = ""


@dataclass
class _ServerHandle:
    name: str
    config: McpServerConfig
    exit_stack: AsyncExitStack | None = None
    session: ClientSession | None = None
    server_version: str = "unknown"
    tools: dict[str, ToolSpec] = field(default_factory=dict)
    crash_count: int = 0
    initialized: bool = False


def compute_args_hash(arguments: dict[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_command(command: str) -> str:
    if command in {"python", "python3"}:
        return sys.executable
    return command


class McpClientHub:
    """Manages stdio MCP server connections, dynamic tool discovery, and resilient tool calls."""

    def __init__(
        self,
        server_configs: dict[str, McpServerConfig],
        *,
        workspace_root: Path,
        max_restarts: int = 2,
        init_timeout_s: float = 15.0,
    ) -> None:
        self._workspace_root = workspace_root.resolve()
        self._max_restarts = max_restarts
        self._init_timeout_s = init_timeout_s
        self._handles: dict[str, _ServerHandle] = {
            name: _ServerHandle(name=name, config=cfg)
            for name, cfg in server_configs.items()
            if cfg.enabled
        }
        self._locks: dict[str, asyncio.Lock] = {name: asyncio.Lock() for name in self._handles}

    @classmethod
    def from_config_file(
        cls,
        config_path: Path,
        *,
        workspace_root: Path,
        only_servers: set[str] | None = None,
        max_restarts: int = 2,
        init_timeout_s: float = 15.0,
    ) -> McpClientHub:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        raw_servers = raw.get("mcpServers", {})
        configs: dict[str, McpServerConfig] = {}
        for name, entry in raw_servers.items():
            if only_servers is not None and name not in only_servers:
                continue
            cfg = McpServerConfig.model_validate(entry)
            if cfg.transport != "stdio":
                raise ValueError(f"Server '{name}' uses unsupported transport '{cfg.transport}'")
            configs[name] = cfg
        return cls(
            configs,
            workspace_root=workspace_root,
            max_restarts=max_restarts,
            init_timeout_s=init_timeout_s,
        )

    @property
    def configured_servers(self) -> list[str]:
        return list(self._handles.keys())

    def is_server_running(self, server_name: str) -> bool:
        handle = self._handles.get(server_name)
        return bool(handle and handle.initialized and handle.session is not None)

    async def __aenter__(self) -> McpClientHub:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close_all()

    async def _list_roots_callback(
        self,
        context: Any,
        params: Any = None,
    ) -> types.ListRootsResult:
        return types.ListRootsResult(
            roots=[
                types.Root(
                    uri=self._workspace_root.as_uri(),
                    name="workspace",
                )
            ]
        )

    async def _start_handle_unlocked(self, handle: _ServerHandle) -> None:
        await self._close_handle_unlocked(handle)

        env = os.environ.copy()
        env.update(handle.config.env)
        env["VERIAGENT_WORKSPACE_ROOT"] = str(self._workspace_root)

        params = StdioServerParameters(
            command=_resolve_command(handle.config.command),
            args=list(handle.config.args),
            env=env,
            cwd=str(self._workspace_root),
        )

        stack = AsyncExitStack()
        try:
            read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(
                ClientSession(
                    read_stream,
                    write_stream,
                    list_roots_callback=self._list_roots_callback,
                    client_info=types.Implementation(name="veriagent-hub", version="0.1.0"),
                )
            )
            init_res = await asyncio.wait_for(session.initialize(), timeout=self._init_timeout_s)
            server_version = (
                init_res.server_info.version
                if init_res.server_info and init_res.server_info.version
                else "unknown"
            )
            tools_res = await asyncio.wait_for(session.list_tools(), timeout=self._init_timeout_s)

            discovered: dict[str, ToolSpec] = {}
            for tool in tools_res.tools:
                spec = self._parse_tool_spec(handle.name, server_version, tool)
                discovered[spec.full_name] = spec

            handle.exit_stack = stack
            handle.session = session
            handle.server_version = server_version
            handle.tools = discovered
            handle.initialized = True
        except Exception:
            await stack.aclose()
            handle.exit_stack = None
            handle.session = None
            handle.initialized = False
            raise

    async def _close_handle_unlocked(self, handle: _ServerHandle) -> None:
        handle.initialized = False
        handle.session = None
        if handle.exit_stack is not None:
            stack = handle.exit_stack
            handle.exit_stack = None
            with suppress(Exception):
                await stack.aclose()

    def _parse_tool_spec(
        self,
        server_name: str,
        server_version: str,
        tool: types.Tool,
    ) -> ToolSpec:
        raw_meta = tool.meta or {}
        veri_meta = raw_meta.get("veriagent")
        if not isinstance(veri_meta, dict):
            raise ValueError(
                f"MCP tool '{server_name}.{tool.name}' is missing required "
                "`_meta.veriagent` metadata"
            )
        meta = ToolMeta.model_validate(veri_meta)

        annotations = tool.annotations
        read_only = (
            bool(annotations.read_only_hint)
            if annotations and annotations.read_only_hint is not None
            else False
        )
        destructive = (
            bool(annotations.destructive_hint)
            if annotations and annotations.destructive_hint is not None
            else False
        )
        schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}

        return ToolSpec(
            server=server_name,
            name=tool.name,
            full_name=f"{server_name}.{tool.name}",
            description=tool.description or "",
            input_schema=schema,
            read_only_hint=read_only,
            destructive_hint=destructive,
            meta=meta,
            server_version=server_version,
        )

    async def initialize_server(self, server_name: str) -> str:
        """Lazy-start and health-check a single MCP server; returns server version."""
        handle = self._handles.get(server_name)
        if handle is None:
            raise KeyError(f"Unknown or disabled MCP server: '{server_name}'")

        async with self._locks[server_name]:
            if not handle.initialized:
                await self._start_handle_unlocked(handle)
            return handle.server_version

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
        """Discover all tools dynamically across enabled servers via MCP `tools/list`.

        True lazy-start (ADR D1): when `phase` is given and an uninitialized server declares
        `phases` in `mcp_servers.json` that exclude `phase`, defer starting that server until
        a matching phase or explicit tool call needs it.
        """
        specs: list[ToolSpec] = []
        for server_name, handle in self._handles.items():
            if (
                phase is not None
                and not handle.initialized
                and handle.config.phases is not None
                and phase not in handle.config.phases
            ):
                continue
            async with self._locks[server_name]:
                if not handle.initialized:
                    await self._start_handle_unlocked(handle)
                for spec in handle.tools.values():
                    if phase is None or phase in spec.meta.phases:
                        specs.append(spec)
        specs.sort(key=lambda s: (s.meta.stage, s.full_name))
        return specs

    async def get_tool(self, full_name: str) -> ToolSpec | None:
        if "." not in full_name:
            return None
        server_name, _ = full_name.split(".", 1)
        handle = self._handles.get(server_name)
        if handle is None:
            return None
        async with self._locks[server_name]:
            if not handle.initialized:
                await self._start_handle_unlocked(handle)
            return handle.tools.get(full_name)

    async def read_resource(self, server_name: str, uri: str) -> str:
        handle = self._handles.get(server_name)
        if handle is None:
            raise KeyError(f"Unknown or disabled MCP server: '{server_name}'")
        async with self._locks[server_name]:
            if not handle.initialized:
                await self._start_handle_unlocked(handle)
            assert handle.session is not None
            result = await handle.session.read_resource(uri)
            parts: list[str] = []
            for item in result.contents:
                text = getattr(item, "text", None)
                if text is not None:
                    parts.append(text)
            return "\n".join(parts)

    async def call_tool(
        self,
        full_name: str,
        arguments: dict[str, Any],
        *,
        hypothesis_id: str | None = None,
        workspace_epoch: int = 0,
        timeout_override_s: float | None = None,
        execution_id: str | None = None,
        step_id: str | None = None,
    ) -> ExecutionResult:
        """Invoke a namespaced `server.tool` via MCP `tools/call` with timeout and restart guard."""
        exec_id = execution_id or new_execution_id()
        st_id = step_id or new_step_id()
        args_hash = compute_args_hash(arguments)
        started = time.perf_counter()

        if "." not in full_name:
            err = ExecutionError(
                error_code="INVALID_TOOL_NAME",
                error_type=ExecutionErrorType.RESOLUTION,
                message=f"Tool name must be namespaced as 'server.tool', got '{full_name}'",
                recoverable=True,
            )
            return ExecutionResult(
                execution_id=exec_id,
                step_id=st_id,
                tool_name=full_name,
                status=ToolRunStatus.ERROR,
                error=err,
            )

        server_name, raw_tool_name = full_name.split(".", 1)
        handle = self._handles.get(server_name)
        if handle is None:
            err = ExecutionError(
                error_code="SERVER_NOT_FOUND",
                error_type=ExecutionErrorType.RESOLUTION,
                message=f"MCP server '{server_name}' is not configured or enabled",
                recoverable=False,
            )
            return ExecutionResult(
                execution_id=exec_id,
                step_id=st_id,
                tool_name=full_name,
                status=ToolRunStatus.ERROR,
                error=err,
            )

        async with self._locks[server_name]:
            attempts = 0
            last_transport_error: str | None = None

            while attempts <= self._max_restarts:
                try:
                    if not handle.initialized:
                        await self._start_handle_unlocked(handle)
                    spec = handle.tools.get(full_name)
                    if spec is None:
                        duration_ms = int((time.perf_counter() - started) * 1000)
                        run = ToolRun(
                            server=server_name,
                            tool=raw_tool_name,
                            tool_version=handle.server_version,
                            args_hash=args_hash,
                            workspace_epoch=workspace_epoch,
                            hypothesis_id=hypothesis_id,
                            status=ToolRunStatus.ERROR,
                            summary=f"Tool '{full_name}' not advertised by server '{server_name}'",
                            duration_ms=duration_ms,
                        )
                        return ExecutionResult(
                            execution_id=exec_id,
                            step_id=st_id,
                            tool_name=full_name,
                            status=ToolRunStatus.ERROR,
                            tool_run=run,
                            error=ExecutionError(
                                error_code="TOOL_NOT_FOUND",
                                error_type=ExecutionErrorType.RESOLUTION,
                                message=run.summary,
                                recoverable=True,
                            ),
                            duration_ms=duration_ms,
                        )

                    timeout_s = (
                        timeout_override_s
                        if timeout_override_s is not None
                        else spec.meta.timeout_s
                    )
                    assert handle.session is not None
                    call_res = await asyncio.wait_for(
                        handle.session.call_tool(raw_tool_name, arguments),
                        timeout=timeout_s,
                    )
                    duration_ms = int((time.perf_counter() - started) * 1000)
                    return self._build_execution_result(
                        exec_id=exec_id,
                        step_id=st_id,
                        server_name=server_name,
                        raw_tool_name=raw_tool_name,
                        server_version=handle.server_version,
                        args_hash=args_hash,
                        workspace_epoch=workspace_epoch,
                        hypothesis_id=hypothesis_id,
                        duration_ms=duration_ms,
                        call_result=call_res,
                    )

                except TimeoutError:
                    await self._cancel_and_reset_unlocked(handle, reason="Client timeout exceeded")
                    duration_ms = int((time.perf_counter() - started) * 1000)
                    msg = f"MCP call '{full_name}' timed out after {timeout_s}s"
                    run = ToolRun(
                        server=server_name,
                        tool=raw_tool_name,
                        tool_version=handle.server_version,
                        args_hash=args_hash,
                        workspace_epoch=workspace_epoch,
                        hypothesis_id=hypothesis_id,
                        status=ToolRunStatus.TIMEOUT,
                        summary=msg,
                        duration_ms=duration_ms,
                    )
                    return ExecutionResult(
                        execution_id=exec_id,
                        step_id=st_id,
                        tool_name=full_name,
                        status=ToolRunStatus.TIMEOUT,
                        tool_run=run,
                        error=ExecutionError(
                            error_code="MCP_TIMEOUT",
                            error_type=ExecutionErrorType.TIMEOUT,
                            message=msg,
                            recoverable=False,
                        ),
                        duration_ms=duration_ms,
                    )

                except Exception as exc:
                    # Transport / server crash error: restart up to max_restarts times
                    last_transport_error = f"{type(exc).__name__}: {exc}"
                    handle.crash_count += 1
                    await self._close_handle_unlocked(handle)
                    attempts += 1
                    if attempts > self._max_restarts:
                        break

            duration_ms = int((time.perf_counter() - started) * 1000)
            msg = (
                f"MCP server '{server_name}' crashed after {self._max_restarts} restarts: "
                f"{last_transport_error}"
            )
            run = ToolRun(
                server=server_name,
                tool=raw_tool_name,
                tool_version=handle.server_version,
                args_hash=args_hash,
                workspace_epoch=workspace_epoch,
                hypothesis_id=hypothesis_id,
                status=ToolRunStatus.ERROR,
                summary=msg,
                duration_ms=duration_ms,
            )
            return ExecutionResult(
                execution_id=exec_id,
                step_id=st_id,
                tool_name=full_name,
                status=ToolRunStatus.ERROR,
                tool_run=run,
                error=ExecutionError(
                    error_code="MCP_TRANSPORT_CRASH",
                    error_type=ExecutionErrorType.TRANSPORT,
                    message=msg,
                    recoverable=False,
                    is_business_error=False,
                ),
                duration_ms=duration_ms,
            )

    async def _cancel_and_reset_unlocked(self, handle: _ServerHandle, reason: str) -> None:
        if handle.session is not None:
            try:
                notif = types.ClientNotification(
                    types.CancelledNotification(
                        params=types.CancelledNotificationParams(
                            request_id="timeout",
                            reason=reason,
                        )
                    )
                )
                await asyncio.wait_for(handle.session.send_notification(notif), timeout=1.0)
            except Exception:
                pass
        await self._close_handle_unlocked(handle)

    def _build_execution_result(
        self,
        *,
        exec_id: str,
        step_id: str,
        server_name: str,
        raw_tool_name: str,
        server_version: str,
        args_hash: str,
        workspace_epoch: int,
        hypothesis_id: str | None,
        duration_ms: int,
        call_result: Any,
    ) -> ExecutionResult:
        full_name = f"{server_name}.{raw_tool_name}"
        payload = self._extract_payload(call_result)
        is_error = bool(getattr(call_result, "is_error", False))
        tool_version = str(payload.get("tool_version") or server_version)
        resource_uri = payload.get("resource_uri")
        sha256 = payload.get("sha256")

        if is_error:
            err_code = str(payload.get("error_code", "MCP_TOOL_BUSINESS_ERROR"))
            recoverable = bool(payload.get("recoverable", True))
            msg = str(
                payload.get("message")
                or payload.get("stderr")
                or payload.get("text")
                or "Tool returned error"
            )
            raw_violations = payload.get("violations")
            if isinstance(raw_violations, list) and raw_violations:
                formatted_v = "; ".join(
                    f"[{v.get('rule', 'LINT')}] {v.get('message', '')}"
                    if isinstance(v, dict)
                    else str(v)
                    for v in raw_violations
                )
                if formatted_v and formatted_v not in msg:
                    msg = f"{msg} | Violations: {formatted_v}"
            run = ToolRun(
                server=server_name,
                tool=raw_tool_name,
                tool_version=tool_version,
                args_hash=args_hash,
                workspace_epoch=workspace_epoch,
                hypothesis_id=hypothesis_id,
                status=ToolRunStatus.FAILED,
                summary=msg[:1000],
                resource_uri=resource_uri,
                sha256=sha256,
                duration_ms=duration_ms,
            )
            return ExecutionResult(
                execution_id=exec_id,
                step_id=step_id,
                tool_name=full_name,
                status=ToolRunStatus.FAILED,
                tool_run=run,
                output=ToolOutput(
                    data=payload,
                    metadata={"server_version": server_version},
                    resource_uri=resource_uri,
                    sha256=sha256,
                ),
                error=ExecutionError(
                    error_code=err_code,
                    error_type=ExecutionErrorType.BUSINESS,
                    message=msg,
                    recoverable=recoverable,
                    is_business_error=True,
                ),
                duration_ms=duration_ms,
            )

        if payload.get("status") == ToolRunStatus.NOT_APPLICABLE.value:
            reason = str(payload.get("reason") or "Server reported tool not applicable")
            run = ToolRun(
                server=server_name,
                tool=raw_tool_name,
                tool_version=tool_version,
                args_hash=args_hash,
                workspace_epoch=workspace_epoch,
                hypothesis_id=hypothesis_id,
                status=ToolRunStatus.NOT_APPLICABLE,
                summary=reason,
                not_applicable_reason=reason,
                resource_uri=resource_uri,
                sha256=sha256,
                duration_ms=duration_ms,
            )
            return ExecutionResult(
                execution_id=exec_id,
                step_id=step_id,
                tool_name=full_name,
                status=ToolRunStatus.NOT_APPLICABLE,
                tool_run=run,
                output=ToolOutput(
                    data=payload,
                    metadata={"server_version": server_version},
                    resource_uri=resource_uri,
                    sha256=sha256,
                ),
                duration_ms=duration_ms,
            )

        run = ToolRun(
            server=server_name,
            tool=raw_tool_name,
            tool_version=tool_version,
            args_hash=args_hash,
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            status=ToolRunStatus.OK,
            summary=f"Completed {full_name}",
            resource_uri=resource_uri,
            sha256=sha256,
            duration_ms=duration_ms,
        )
        return ExecutionResult(
            execution_id=exec_id,
            step_id=step_id,
            tool_name=full_name,
            status=ToolRunStatus.OK,
            tool_run=run,
            output=ToolOutput(
                data=payload,
                metadata={"server_version": server_version},
                resource_uri=resource_uri,
                sha256=sha256,
            ),
            duration_ms=duration_ms,
        )

    @staticmethod
    def _extract_payload(call_result: Any) -> dict[str, Any]:
        structured = getattr(call_result, "structured_content", None)
        if isinstance(structured, dict) and structured:
            return structured

        content = getattr(call_result, "content", None) or []
        texts: list[str] = []
        for item in content:
            txt = getattr(item, "text", None)
            if isinstance(txt, str):
                texts.append(txt)
        joined = "\n".join(texts).strip()
        if joined:
            try:
                parsed = json.loads(joined)
                if isinstance(parsed, dict):
                    return parsed
                return {"result": parsed}
            except json.JSONDecodeError:
                return {"text": joined}
        return {}

    async def close_all(self) -> None:
        for server_name, handle in self._handles.items():
            async with self._locks[server_name]:
                await self._close_handle_unlocked(handle)
