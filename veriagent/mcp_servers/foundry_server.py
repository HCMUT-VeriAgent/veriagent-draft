"""Isolated stdio MCP server for Foundry compilation, PoC lint, and testing (ADR D1, D3, D9)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.mcpserver import Context, MCPServer

from veriagent.mcp_servers.common import (
    ArtifactStore,
    detect_binary_version,
    file_uri_to_path,
    get_env_workspace_roots,
    resolve_within_roots,
    run_subprocess_isolated,
    veriagent_meta,
)
from veriagent.mcp_servers.poc_lint import lint_poc_source
from veriagent.schemas.ids import new_run_id

FORCED_SANDBOX_ENV: dict[str, str] = {
    "FOUNDRY_FFI": "false",
    "FOUNDRY_FS_PERMISSIONS": "[]",
}

artifact_store = ArtifactStore()
server = MCPServer(name="foundry", version="0.1.0", log_level="WARNING")


async def _get_roots(ctx: Context[Any, Any] | None) -> list[Path]:
    if ctx is not None:
        try:
            res = await ctx.session.list_roots()
            if res.roots:
                return [file_uri_to_path(str(r.uri)) for r in res.roots]
        except Exception:
            pass
    return get_env_workspace_roots()


def _make_result(payload: dict[str, Any], *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))],
        structured_content=payload,
        is_error=is_error,
    )


def _is_compiler_error(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    return any(
        token in combined
        for token in (
            "compiler run failed",
            "parsererror",
            "declarationerror",
            "typeerror",
            "error (2314)",
            "error (7576)",
            "error (9582)",
        )
    )


async def _exec_forge(
    args: list[str],
    *,
    cwd: Path,
    timeout_s: float = 90.0,
) -> tuple[int, str, str, bool]:
    forge_bin = shutil.which("forge")
    if not forge_bin:
        return (-1, "", "forge binary not found in PATH", False)
    return await run_subprocess_isolated(
        [forge_bin, *args],
        cwd=cwd,
        env=FORCED_SANDBOX_ENV,
        timeout_s=timeout_s,
    )


@server.resource("veriagent://runs/{run_id}/{artifact}")
def read_run_artifact(run_id: str, artifact: str) -> str:
    """Serve offloaded Foundry traces and compiler logs via MCP resource URI."""
    return artifact_store.read_uri(f"veriagent://runs/{run_id}/{artifact}")


@server.tool(
    name="compile_project",
    description="Compile a Foundry project with FFI disabled and return compiler diagnostics.",
    annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    meta=veriagent_meta(
        phases=["SCOPING", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=120.0,
    ),
)
async def compile_project(
    project_root: str,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved_root = resolve_within_roots(project_root, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved_root.is_dir():
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"Project root '{project_root}' is not an existing directory",
            }
        )

    rc, stdout, stderr, timed_out = await _exec_forge(["build"], cwd=resolved_root, timeout_s=115.0)
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "FORGE_TIMEOUT", "message": stderr},
            is_error=True,
        )

    if rc != 0:
        is_comp = _is_compiler_error(stdout, stderr)
        return _make_result(
            {
                "status": "failed",
                "error_code": "COMPILER_ERROR" if is_comp else "FORGE_BUILD_ERROR",
                "recoverable": is_comp,
                "exit_code": rc,
                "stdout": stdout[:4000],
                "stderr": stderr[:4000],
            },
            is_error=True,
        )

    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("forge"),
            "compiled": True,
            "stdout": stdout[:2000],
        }
    )


@server.tool(
    name="run_test",
    description=(
        "Lint a Foundry PoC test file (ADR D3) and run `forge test -vvvv --json` in sandbox."
    ),
    annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    meta=veriagent_meta(
        phases=["VERIFY"],
        capability="dynamic",
        stage=3,
        timeout_s=90.0,
    ),
)
async def run_test(
    project_root: str,
    match_path: str,
    match_test: str | None = None,
    target_contract: str | None = None,
    allow_privileged_prank: bool = False,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved_root = resolve_within_roots(project_root, roots)
        poc_path = resolve_within_roots(
            match_path if Path(match_path).is_absolute() else resolved_root / match_path,
            roots,
        )
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not poc_path.is_file():
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_FILE_NOT_FOUND",
                "recoverable": True,
                "message": f"PoC file not found: {match_path}",
            },
            is_error=True,
        )

    # Mandatory pre-execution PoC Lint (ADR D3)
    poc_source = poc_path.read_text(encoding="utf-8", errors="replace")
    lint_result = lint_poc_source(
        poc_source,
        target_contract=target_contract,
        allow_privileged_prank=allow_privileged_prank,
    )
    if not lint_result.passed:
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_LINT_FAILED",
                "recoverable": True,
                "poc_lint_passed": False,
                "violations": [v.model_dump() for v in lint_result.violations],
                "message": "PoC failed mandatory honesty/safety lint; forge test was not executed.",
            },
            is_error=True,
        )

    rel_match = poc_path.relative_to(resolved_root).as_posix()
    args = ["test", "--match-path", rel_match, "-vvvv", "--json"]
    if match_test:
        args.extend(["--match-test", match_test])

    rc, stdout, stderr, timed_out = await _exec_forge(args, cwd=resolved_root, timeout_s=85.0)
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "FORGE_TIMEOUT", "message": stderr},
            is_error=True,
        )

    if rc != 0 and _is_compiler_error(stdout, stderr):
        return _make_result(
            {
                "status": "failed",
                "error_code": "COMPILER_ERROR",
                "recoverable": True,
                "poc_lint_passed": True,
                "stderr": stderr[:4000],
                "stdout": stdout[:4000],
            },
            is_error=True,
        )

    if rc == -1 and "not found in PATH" in stderr:
        return _make_result(
            {
                "status": "failed",
                "error_code": "FORGE_UNAVAILABLE",
                "recoverable": False,
                "message": stderr,
            },
            is_error=True,
        )

    run_id = new_run_id()
    trace_payload = stdout if stdout.strip() else stderr
    uri, digest = artifact_store.save_text("forge_test_trace.json", trace_payload, run_id=run_id)

    passed = rc == 0
    summary_data: dict[str, Any] = {}
    if stdout.strip():
        try:
            summary_data = json.loads(stdout)
        except json.JSONDecodeError:
            summary_data = {"raw_preview": stdout[:1000]}

    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("forge"),
            "poc_lint_passed": True,
            "passed": passed,
            "exit_code": rc,
            "match_path": rel_match,
            "match_test": match_test,
            "summary": summary_data if len(stdout) <= 4096 else {"keys": list(summary_data.keys())},
            "resource_uri": uri,
            "sha256": digest,
        }
    )


@server.tool(
    name="run_fuzz_invariant",
    description="Run Foundry fuzz/invariant tests in sandbox with FFI disabled.",
    annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    meta=veriagent_meta(
        phases=["VERIFY"],
        capability="fuzz",
        stage=3,
        timeout_s=180.0,
    ),
)
async def run_fuzz_invariant(
    project_root: str,
    match_path: str,
    match_test: str | None = None,
    fuzz_runs: int = 256,
    target_contract: str | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved_root = resolve_within_roots(project_root, roots)
        poc_path = resolve_within_roots(
            match_path if Path(match_path).is_absolute() else resolved_root / match_path,
            roots,
        )
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not poc_path.is_file():
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_FILE_NOT_FOUND",
                "recoverable": True,
                "message": f"Fuzz test file not found: {match_path}",
            },
            is_error=True,
        )

    lint_result = lint_poc_source(
        poc_path.read_text(encoding="utf-8", errors="replace"),
        target_contract=target_contract,
    )
    if not lint_result.passed:
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_LINT_FAILED",
                "recoverable": True,
                "violations": [v.model_dump() for v in lint_result.violations],
            },
            is_error=True,
        )

    rel_match = poc_path.relative_to(resolved_root).as_posix()
    args = ["test", "--match-path", rel_match, "--fuzz-runs", str(fuzz_runs), "-vvv", "--json"]
    if match_test:
        args.extend(["--match-test", match_test])

    rc, stdout, stderr, timed_out = await _exec_forge(args, cwd=resolved_root, timeout_s=175.0)
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "FORGE_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if rc != 0 and _is_compiler_error(stdout, stderr):
        return _make_result(
            {
                "status": "failed",
                "error_code": "COMPILER_ERROR",
                "recoverable": True,
                "stderr": stderr[:4000],
            },
            is_error=True,
        )

    run_id = new_run_id()
    uri, digest = artifact_store.save_text(
        "forge_fuzz_trace.json",
        stdout if stdout.strip() else stderr,
        run_id=run_id,
    )
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("forge"),
            "poc_lint_passed": True,
            "passed": rc == 0,
            "fuzz_runs": fuzz_runs,
            "resource_uri": uri,
            "sha256": digest,
        }
    )


@server.tool(
    name="get_storage_layout",
    description="Inspect Solidity contract storage slots layout via `forge inspect`.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["HYPOTHESIS", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=60.0,
    ),
)
async def get_storage_layout(
    project_root: str,
    contract_name: str,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved_root = resolve_within_roots(project_root, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved_root.is_dir():
        return _make_result(
            {"status": "not_applicable", "reason": f"Invalid project directory '{project_root}'"}
        )

    rc, stdout, stderr, timed_out = await _exec_forge(
        ["inspect", contract_name, "storage-layout", "--json"],
        cwd=resolved_root,
        timeout_s=55.0,
    )
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "FORGE_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if rc != 0:
        return _make_result(
            {
                "status": "failed",
                "error_code": "FORGE_INSPECT_ERROR",
                "recoverable": True,
                "message": stderr or stdout,
            },
            is_error=True,
        )

    try:
        layout = json.loads(stdout)
    except json.JSONDecodeError:
        layout = {"raw": stdout[:4000]}

    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("forge"),
            "contract_name": contract_name,
            "storage_layout": layout,
        }
    )


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
