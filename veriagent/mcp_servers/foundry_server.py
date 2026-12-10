"""Isolated stdio MCP server for Foundry compilation, PoC lint, and testing (ADR D1, D3, D9)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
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
from veriagent.mcp_servers.poc_lint import (
    _extract_functions,
    _strip_comments,
    format_lint_violations,
    lint_poc_source,
)
from veriagent.schemas.ids import new_run_id

FORCED_SANDBOX_ENV: dict[str, str] = {
    "FOUNDRY_FFI": "false",
    "FOUNDRY_FS_PERMISSIONS": "[]",
}
POC_SUBDIR = Path("test") / "veriagent_poc"
_SAFE_HYP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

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


def _extract_compiler_error_message(stdout: str, stderr: str, *, max_chars: int = 2000) -> str:
    """Return concise Solidity compiler diagnostic message from stderr/stdout."""
    primary = stderr.strip() or stdout.strip()
    if not primary:
        return "Solidity compiler failed with no diagnostic output."
    return primary[:max_chars]


def _parse_forge_json(stdout: str) -> dict[str, Any] | None:
    """Parse Forge `--json` output even if compiler warnings precede the JSON payload."""
    stripped = stdout.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Fallback: scan lines from bottom for a JSON object emitted by `forge test --json`
    for line in reversed(stripped.splitlines()):
        cand = line.strip()
        if cand.startswith("{") and cand.endswith("}"):
            try:
                parsed = json.loads(cand)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue

    brace_idx = stripped.find("{")
    if brace_idx != -1:
        try:
            parsed = json.loads(stripped[brace_idx:])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None


def _extract_forge_test_summary(
    stdout: str,
    stderr: str,
) -> tuple[dict[str, Any], str, list[str]]:
    """Extract compact per-test statuses, revert/assertion reasons, and decoded logs.

    Never discards test failure details into `{"keys": [...]}` even when `-vvvv` output is huge.
    Returns `(summary_dict, failure_summary_text, executed_test_names)`.
    """
    parsed = _parse_forge_json(stdout)
    executed_names: list[str] = []
    if parsed is not None:
        compact_tests: list[dict[str, Any]] = []
        failures: list[str] = []
        for contract_key, suite in parsed.items():
            if not isinstance(suite, dict):
                continue
            test_results = suite.get("test_results")
            if not isinstance(test_results, dict):
                continue
            for test_name, detail in test_results.items():
                executed_names.append(str(test_name))
                if not isinstance(detail, dict):
                    continue
                status = str(detail.get("status", "Unknown"))
                reason = detail.get("reason")
                reason_str = str(reason).strip() if reason is not None else ""
                raw_logs = detail.get("decoded_logs") or []
                logs = [str(item)[:200] for item in raw_logs[:8]]
                entry: dict[str, Any] = {
                    "contract": str(contract_key),
                    "test": str(test_name),
                    "status": status,
                }
                if reason_str:
                    entry["reason"] = reason_str[:500]
                if logs:
                    entry["decoded_logs"] = logs
                if detail.get("counterexample"):
                    entry["counterexample"] = detail["counterexample"]
                compact_tests.append(entry)
                if status.lower() != "success":
                    reason_part = f" — {reason_str[:300]}" if reason_str else ""
                    failures.append(f"{test_name} [{status}]{reason_part}")

        if compact_tests:
            summary: dict[str, Any] = {
                "test_count": len(compact_tests),
                "tests": compact_tests[:20],
            }
            failure_summary = "; ".join(failures)[:1500]
            return summary, failure_summary, executed_names
        return {"keys": list(parsed.keys())[:20]}, "", executed_names

    # Non-JSON fallback: extract failure lines or tail (where Forge prints `[FAIL...]`)
    combined = (stdout or stderr).strip()
    if not combined:
        return {}, "", []
    fail_lines = [
        line.strip()
        for line in combined.splitlines()
        if any(tok in line for tok in ("[FAIL", "Error", "Revert", "revert", "Assertion", "panic"))
    ]
    tail = "\n".join(fail_lines[-15:]) if fail_lines else combined[-1500:]
    return {"raw_tail": tail[:1500]}, tail[:1500], []


def _write_poc_file_atomic(
    resolved_root: Path,
    roots: list[Path],
    hypothesis_id: str,
    test_contract_code: str,
) -> tuple[Path, str, str]:
    """Atomically write PoC into `<resolved_root>/test/veriagent_poc/PoC_<id>.t.sol`."""
    if not _SAFE_HYP_ID_RE.match(hypothesis_id):
        raise ValueError(
            f"Unsafe hypothesis_id '{hypothesis_id}'; only [A-Za-z0-9_-] allowed "
            "to prevent writing outside test/veriagent_poc/"
        )
    if not test_contract_code.strip():
        raise ValueError("test_contract_code must be non-empty")

    poc_dir = (resolved_root / POC_SUBDIR).resolve()
    resolve_within_roots(poc_dir, roots)
    poc_dir.mkdir(parents=True, exist_ok=True)
    target_file = (poc_dir / f"PoC_{hypothesis_id}.t.sol").resolve()
    target_file.relative_to(poc_dir)

    encoded = test_contract_code.encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    fd, tmp_name = tempfile.mkstemp(prefix=".poc_", suffix=".tmp", dir=str(poc_dir))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
        os.replace(tmp_name, target_file)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    rel_path = target_file.relative_to(resolved_root).as_posix()
    return target_file, rel_path, digest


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
                "message": _extract_compiler_error_message(stdout, stderr),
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
        "Lint a Foundry verification test (ADR D3) and run `forge test -vvvv --json` in sandbox. "
        "Optionally provide `test_contract_code` + `hypothesis_id` to write, lint, and execute "
        "atomically in one step, and `vulnerability_type` for class-specific PoC lint checks. "
        "Set `verify_guard=true` ONLY when proving a valid guard blocks the trigger (`REJECTED`), "
        "never for vulnerability confirmation."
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
    match_path: str | None = None,
    match_test: str | None = None,
    target_contract: str | None = None,
    allow_privileged_prank: bool = False,
    verify_guard: bool = False,
    test_contract_code: str | None = None,
    hypothesis_id: str | None = None,
    vulnerability_type: str | None = None,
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

    wrote_poc_rel: str | None = None
    if test_contract_code is not None:
        if not hypothesis_id:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "MISSING_HYPOTHESIS_ID",
                    "recoverable": True,
                    "message": (
                        "`hypothesis_id` is required when passing `test_contract_code` "
                        "to `foundry.run_test`."
                    ),
                },
                is_error=True,
            )
        try:
            poc_path, wrote_poc_rel, _ = _write_poc_file_atomic(
                resolved_root,
                roots,
                hypothesis_id,
                test_contract_code,
            )
        except (PermissionError, ValueError) as exc:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "SANDBOX_VIOLATION",
                    "recoverable": True,
                    "message": str(exc),
                },
                is_error=True,
            )
    else:
        if not match_path:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "MISSING_MATCH_PATH",
                    "recoverable": True,
                    "message": (
                        "Provide either `match_path` (existing PoC file) or "
                        "`test_contract_code` + `hypothesis_id`."
                    ),
                },
                is_error=True,
            )
        try:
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
        verify_guard=verify_guard,
        vulnerability_type=vulnerability_type,
    )
    if not lint_result.passed:
        detail = format_lint_violations(lint_result.violations)
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_LINT_FAILED",
                "recoverable": True,
                "poc_lint_passed": False,
                "is_defensive_test": lint_result.is_defensive_test,
                "violations": [v.model_dump() for v in lint_result.violations],
                "message": (
                    f"PoC failed mandatory honesty/safety lint ({detail}); "
                    "forge test was not executed."
                ),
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
                "message": _extract_compiler_error_message(stdout, stderr),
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
    summary_data, failure_summary, executed_tests = _extract_forge_test_summary(stdout, stderr)
    if passed and not executed_tests:
        defined_tests = [
            name
            for name, _ in _extract_functions(_strip_comments(poc_source))
            if name.startswith("test")
        ]
        hint = (
            f" Available test function(s) in {rel_match}: {', '.join(defined_tests)}."
            if defined_tests
            else f" No `function test*()` matched in {rel_match}."
        )
        return _make_result(
            {
                "status": "failed",
                "error_code": "NO_TESTS_MATCHED",
                "recoverable": True,
                "poc_lint_passed": True,
                "passed": False,
                "exploit_reproduced": False,
                "match_path": rel_match,
                "match_test": match_test,
                "available_tests": defined_tests,
                "message": (
                    f"forge test exited 0 but executed 0 tests (match_test={match_test!r} "
                    f"did not match any function).{hint} Omit `match_test` or pass an exact "
                    "defined test function name."
                ),
            },
            is_error=True,
        )

    payload: dict[str, Any] = {
        "status": "ok",
        "tool_version": detect_binary_version("forge"),
        "poc_lint_passed": True,
        "is_defensive_test": bool(verify_guard or lint_result.is_defensive_test),
        "passed": passed,
        "exploit_reproduced": bool(
            passed and not verify_guard and not lint_result.is_defensive_test
        ),
        "exit_code": rc,
        "match_path": rel_match,
        "match_test": match_test,
        "summary": summary_data,
        "resource_uri": uri,
        "sha256": digest,
    }
    if wrote_poc_rel is not None:
        payload["poc_path"] = str(poc_path)
        payload["relative_path"] = wrote_poc_rel
    if verify_guard and passed:
        guard_label = match_test or (executed_tests[0] if executed_tests else "guard_revert")
        payload["guard_proved"] = True
        payload["reverted_at_guard"] = guard_label
    if not passed and failure_summary:
        payload["failure_summary"] = failure_summary

    return _make_result(payload)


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
        detail = format_lint_violations(lint_result.violations)
        return _make_result(
            {
                "status": "failed",
                "error_code": "POC_LINT_FAILED",
                "recoverable": True,
                "poc_lint_passed": False,
                "violations": [v.model_dump() for v in lint_result.violations],
                "message": (
                    f"Fuzz PoC failed mandatory honesty/safety lint ({detail}); "
                    "forge test was not executed."
                ),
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
                "message": _extract_compiler_error_message(stdout, stderr),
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
    summary_data, failure_summary, _ = _extract_forge_test_summary(stdout, stderr)
    fuzz_payload: dict[str, Any] = {
        "status": "ok",
        "tool_version": detect_binary_version("forge"),
        "poc_lint_passed": True,
        "passed": rc == 0,
        "fuzz_runs": fuzz_runs,
        "summary": summary_data,
        "resource_uri": uri,
        "sha256": digest,
    }
    if rc != 0 and failure_summary:
        fuzz_payload["failure_summary"] = failure_summary
    return _make_result(fuzz_payload)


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
