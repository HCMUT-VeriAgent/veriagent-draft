"""Unit tests for McpClientHub over real stdio pipes using dummy_mcp_server.py (ADR D1, D2)."""

import sys
from pathlib import Path

from veriagent.core.mcp_hub import McpClientHub, McpServerConfig
from veriagent.schemas import AuditPhase, ExecutionErrorType, ToolRunStatus

DUMMY_SERVER = Path(__file__).resolve().parents[1] / "fixtures" / "dummy_mcp_server.py"


def _make_hub(workspace: Path, *, max_restarts: int = 2) -> McpClientHub:
    return McpClientHub(
        {
            "dummy": McpServerConfig(
                transport="stdio",
                command=sys.executable,
                args=[str(DUMMY_SERVER)],
                enabled=True,
            )
        },
        workspace_root=workspace,
        max_restarts=max_restarts,
    )


async def test_lazy_start_initialize_list_tools_and_call(tmp_path: Path) -> None:
    async with _make_hub(tmp_path) as hub:
        # Lazy start: not running before first interaction
        assert hub.is_server_running("dummy") is False

        version = await hub.initialize_server("dummy")
        assert version == "0.9.0"
        assert hub.is_server_running("dummy") is True

        all_tools = await hub.list_tools()
        names = {t.full_name for t in all_tools}
        assert "dummy.echo" in names
        assert "dummy.business_error" in names

        recon_tools = await hub.list_tools(phase=AuditPhase.RECON)
        assert [t.full_name for t in recon_tools] == ["dummy.echo"]
        assert recon_tools[0].read_only_hint is True

        res = await hub.call_tool("dummy.echo", {"message": "hello"})
        assert res.status == ToolRunStatus.OK
        assert res.tool_run is not None
        assert res.tool_run.tool_version == "0.9.0"
        assert res.output is not None
        assert res.output.data["message"] == "hello"
        assert tmp_path.resolve().as_uri() in res.output.data["roots"]


async def test_business_error_and_not_applicable_classification(tmp_path: Path) -> None:
    async with _make_hub(tmp_path) as hub:
        err_res = await hub.call_tool("dummy.business_error", {"reason": "bad solidity syntax"})
        assert err_res.status == ToolRunStatus.FAILED
        assert err_res.error is not None
        assert err_res.error.error_type == ExecutionErrorType.BUSINESS
        assert err_res.error.is_business_error is True
        assert err_res.error.recoverable is True

        na_res = await hub.call_tool("dummy.not_applicable_op", {})
        assert na_res.status == ToolRunStatus.NOT_APPLICABLE
        assert na_res.tool_run is not None
        assert na_res.tool_run.not_applicable_reason == "No OnchainTarget configured"


async def test_client_timeout_cancels_and_does_not_hang(tmp_path: Path) -> None:
    import subprocess
    import time

    pid_file = tmp_path / "server_pid.txt"
    async with _make_hub(tmp_path) as hub:
        res = await hub.call_tool(
            "dummy.slow_op",
            {"seconds": 10.0, "pid_file": str(pid_file)},
            timeout_override_s=0.35,
        )
        assert res.status == ToolRunStatus.TIMEOUT
        assert res.error is not None
        assert res.error.error_type == ExecutionErrorType.TIMEOUT
        assert hub.is_server_running("dummy") is False

        # Verify timed-out server process was actually terminated (M2)
        if pid_file.exists():
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 3.0
            alive = True
            while time.monotonic() < deadline and alive:
                check = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {old_pid}", "/NH"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                alive = str(old_pid) in check.stdout
                if alive:
                    time.sleep(0.1)
            assert not alive, f"Timed-out MCP server PID {old_pid} was not killed"

        # Hub cleanly lazy-restarts the server on the next call
        recovery = await hub.call_tool("dummy.echo", {"message": "after-timeout"})
        assert recovery.status == ToolRunStatus.OK
        assert recovery.output is not None
        assert recovery.output.data["message"] == "after-timeout"


async def test_crash_auto_restart_up_to_2_times_then_error(tmp_path: Path) -> None:
    marker_ok = tmp_path / "crash_2.txt"
    marker_fail = tmp_path / "crash_5.txt"

    async with _make_hub(tmp_path, max_restarts=2) as hub:
        # Crashes twice, succeeds on 3rd attempt (within max_restarts=2)
        recovered = await hub.call_tool(
            "dummy.crash_n_times",
            {"marker_file": str(marker_ok), "crash_limit": 2},
        )
        assert recovered.status == ToolRunStatus.OK
        assert recovered.output is not None
        assert recovered.output.data["recovered_on_attempt"] == 3

        # Crashes > 2 times -> returns ToolRun(status="error") instead of hanging
        exhausted = await hub.call_tool(
            "dummy.crash_n_times",
            {"marker_file": str(marker_fail), "crash_limit": 5},
        )
        assert exhausted.status == ToolRunStatus.ERROR
        assert exhausted.tool_run is not None
        assert exhausted.tool_run.status == ToolRunStatus.ERROR
        assert exhausted.error is not None
        assert exhausted.error.error_type == ExecutionErrorType.TRANSPORT


async def test_phase_aware_lazy_start_skips_irrelevant_servers(tmp_path: Path) -> None:
    hub = McpClientHub(
        {
            "verify_only": McpServerConfig(
                transport="stdio",
                command=sys.executable,
                args=[str(DUMMY_SERVER)],
                phases=[AuditPhase.VERIFY],
                enabled=True,
            ),
        },
        workspace_root=tmp_path,
    )
    async with hub:
        # Listing SCOPING tools must NOT start a VERIFY-only server
        scoping = await hub.list_tools(phase=AuditPhase.SCOPING)
        assert scoping == []
        assert hub.is_server_running("verify_only") is False

        # Listing VERIFY tools lazy-starts the server on demand
        verify_tools = await hub.list_tools(phase=AuditPhase.VERIFY)
        assert len(verify_tools) > 0
        assert hub.is_server_running("verify_only") is True
