"""Lightweight stdio MCP server fixture for deterministic McpClientHub unit tests."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.mcpserver import Context, MCPServer
from veriagent.mcp_servers.common import veriagent_meta

server = MCPServer(name="dummy", version="0.9.0", log_level="WARNING")


def _result(payload: dict[str, Any], *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload))],
        structured_content=payload,
        is_error=is_error,
    )


@server.tool(
    name="echo",
    description="Echo input text along with received MCP roots.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["SCOPING", "RECON"], capability="structure", stage=1, timeout_s=5.0
    ),
)
async def echo(message: str, ctx: Context[Any, Any]) -> types.CallToolResult:
    roots = await ctx.session.list_roots()
    return _result(
        {
            "status": "ok",
            "message": message,
            "roots": [str(r.uri) for r in roots.roots],
        }
    )


@server.tool(
    name="business_error",
    description="Return a recoverable MCP business error (isError=True).",
    annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    meta=veriagent_meta(phases=["VERIFY"], capability="dynamic", stage=3, timeout_s=5.0),
)
async def business_error(reason: str) -> types.CallToolResult:
    return _result(
        {
            "status": "failed",
            "error_code": "COMPILER_ERROR",
            "recoverable": True,
            "message": reason,
        },
        is_error=True,
    )


@server.tool(
    name="not_applicable_op",
    description="Return server-owned not_applicable with technical reason.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(phases=["VERIFY"], capability="onchain", stage=4, timeout_s=5.0),
)
async def not_applicable_op() -> types.CallToolResult:
    return _result({"status": "not_applicable", "reason": "No OnchainTarget configured"})


@server.tool(
    name="slow_op",
    description="Sleep longer than client timeout to verify timeout + cancellation.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(phases=["VERIFY"], capability="static", stage=2, timeout_s=0.3),
)
async def slow_op(seconds: float = 5.0, pid_file: str | None = None) -> types.CallToolResult:
    if pid_file:
        Path(pid_file).write_text(str(os.getpid()), encoding="utf-8")
    await asyncio.sleep(seconds)
    return _result({"status": "ok", "slept": seconds})


@server.tool(
    name="crash_n_times",
    description="Crash the server process hard until marker count exceeds limit.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(phases=["VERIFY"], capability="static", stage=2, timeout_s=5.0),
)
async def crash_n_times(marker_file: str, crash_limit: int) -> types.CallToolResult:
    p = Path(marker_file)
    count = int(p.read_text(encoding="utf-8")) if p.exists() else 0
    count += 1
    p.write_text(str(count), encoding="utf-8")
    if count <= crash_limit:
        os._exit(1)
    return _result({"status": "ok", "recovered_on_attempt": count})


if __name__ == "__main__":
    server.run(transport="stdio")
