"""Orchestrator: sole MCP execution gateway, epoch cache, stuck detector, and trace logger.

Implements ADR D1, D2, D7, D10, D13 with zero hard-coded tool names.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any

from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.interfaces import IMcpHub
from veriagent.core.mcp_hub import compute_args_hash
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.schemas import (
    AuditPhase,
    CodeLocation,
    ExecutionError,
    ExecutionErrorType,
    ExecutionRequest,
    ExecutionResult,
    ToolCapability,
    ToolOutput,
    ToolRunStatus,
    ToolSpec,
    new_run_id,
)


def _is_sol_in_src_or_test(raw_path: str) -> bool:
    """Return True iff `raw_path` refers to a Solidity (.sol) file under `src/` or `test/`."""
    norm = raw_path.replace("\\", "/").strip().lstrip("./")
    if not norm.lower().endswith(".sol"):
        return False
    parts = [part.lower() for part in PurePosixPath(norm).parts]
    return "src" in parts or "test" in parts


def _is_isolated_poc_path(raw_path: str) -> bool:
    """Return True iff `raw_path` resides under isolated `test/veriagent_poc/`."""
    norm = raw_path.replace("\\", "/").strip().lstrip("./").lower()
    parts = list(PurePosixPath(norm).parts)
    for idx in range(len(parts) - 1):
        if parts[idx] == "test" and parts[idx + 1] == "veriagent_poc":
            return True
    return False


def _collect_modified_sol_paths(
    tool_spec: ToolSpec,
    request: ExecutionRequest,
    result: ExecutionResult,
) -> list[str]:
    """Collect modified `.sol` paths under `src/` or `test/` generically from request/result."""
    if tool_spec.read_only_hint or result.status != ToolRunStatus.OK:
        return []

    data = result.output.data if result.output and isinstance(result.output.data, dict) else {}

    # 1. Explicit modified/written file lists reported by MCP tool output
    for list_key in ("modified_files", "written_files"):
        raw_list = data.get(list_key)
        if isinstance(raw_list, list):
            return [p for p in raw_list if isinstance(p, str) and _is_sol_in_src_or_test(p)]

    # 2. Explicit write-result markers (e.g. atomic file writer returning bytes_written / path)
    if "bytes_written" in data or "written_path" in data or "poc_path" in data:
        found: list[str] = []
        for path_key in ("relative_path", "poc_path", "written_path", "file_path", "path"):
            raw = data.get(path_key)
            if isinstance(raw, str) and _is_sol_in_src_or_test(raw):
                found.append(raw)
        return found

    # 3. Build/compile/test runners (structure capability or compiler/test output) do not edit .sol
    if tool_spec.meta.capability == ToolCapability.STRUCTURE:
        return []
    if any(key in data for key in ("compiled", "passed", "exit_code")):
        return []

    # 4. Generic mutating tool targeting a .sol path under src/ or test/
    for param_key in ("file_path", "relative_path", "target_file", "path"):
        raw = request.parameters.get(param_key)
        if isinstance(raw, str) and _is_sol_in_src_or_test(raw):
            return [raw]

    return []


def _classify_solidity_mutation(
    tool_spec: ToolSpec,
    request: ExecutionRequest,
    result: ExecutionResult,
) -> str:
    """Classify Solidity write scope: 'none', 'poc_only' (`test/veriagent_poc/`), or 'source'."""
    paths = _collect_modified_sol_paths(tool_spec, request, result)
    if not paths:
        return "none"
    if all(_is_isolated_poc_path(p) for p in paths):
        return "poc_only"
    return "source"


def _modified_solidity_sources(
    tool_spec: ToolSpec,
    request: ExecutionRequest,
    result: ExecutionResult,
) -> bool:
    """Return True iff a tool execution modified non-isolated `.sol` files."""
    return _classify_solidity_mutation(tool_spec, request, result) == "source"


def _extract_target_location(parameters: dict[str, Any]) -> CodeLocation | None:
    """Derive CodeLocation generically from common MCP tool location parameter names."""
    file_val: str | None = None
    for key in ("file", "file_path", "match_path", "target_path"):
        raw = parameters.get(key)
        if isinstance(raw, str) and raw.strip():
            file_val = raw.strip()
            break

    if not file_val:
        return None

    contract_val: str | None = None
    for key in ("contract", "target_contract", "contract_name"):
        raw = parameters.get(key)
        if isinstance(raw, str) and raw.strip():
            contract_val = raw.strip()
            break

    fn_raw = parameters.get("function")
    function_val = fn_raw.strip() if isinstance(fn_raw, str) and fn_raw.strip() else None

    line_start = parameters.get("line_start")
    line_end = parameters.get("line_end")
    start_int = line_start if isinstance(line_start, int) and line_start >= 1 else None
    end_int = line_end if isinstance(line_end, int) and line_end >= 1 else None
    if start_int is not None and end_int is not None and end_int < start_int:
        end_int = start_int

    return CodeLocation(
        file=file_val,
        contract=contract_val,
        function=function_val,
        line_start=start_int,
        line_end=end_int,
    )


class Orchestrator:
    """Routes tool executions through IMcpHub with single-owner epoch caching & stuck checks."""

    def __init__(
        self,
        hub: IMcpHub,
        store: ProjectStore,
        project_id: str,
        *,
        trace_logger: TraceLogger | None = None,
        coverage_gate: CoverageGate | None = None,
        initial_workspace_epoch: int = 0,
        stuck_threshold: int = 2,
    ) -> None:
        self._hub = hub
        self._store = store
        self._project_id = project_id
        self._trace_logger = trace_logger
        self._coverage_gate = coverage_gate
        self._workspace_epoch = initial_workspace_epoch
        self._poc_epoch = 0
        self._stuck_threshold = stuck_threshold
        self._epoch_call_counts: dict[tuple[str, str, str, int, str], int] = defaultdict(int)

    @property
    def workspace_epoch(self) -> int:
        return self._workspace_epoch

    @property
    def poc_epoch(self) -> int:
        return self._poc_epoch

    def bump_workspace_epoch(self) -> int:
        self._workspace_epoch += 1
        return self._workspace_epoch

    def _effective_epoch_for_location(self, target_location: CodeLocation | None) -> int:
        """Keep `src/` read-only caches valid across isolated `test/veriagent_poc/` edits."""
        if target_location is not None and _is_isolated_poc_path(target_location.file):
            return self._workspace_epoch * 1_000_000 + self._poc_epoch
        return self._workspace_epoch

    async def execute(
        self,
        request: ExecutionRequest,
        *,
        current_phase: AuditPhase | None = None,
        skip_stage_check: bool = False,
    ) -> ExecutionResult:
        tool_spec = await self._hub.get_tool(request.tool_name)
        if tool_spec is None:
            return ExecutionResult(
                execution_id=request.execution_id,
                step_id=request.step_id,
                tool_name=request.tool_name,
                status=ToolRunStatus.ERROR,
                error=ExecutionError(
                    error_code="TOOL_NOT_FOUND",
                    error_type=ExecutionErrorType.RESOLUTION,
                    message=f"Tool '{request.tool_name}' is not registered in MCP catalog",
                    recoverable=True,
                ),
            )

        if current_phase is not None and current_phase not in tool_spec.meta.phases:
            return ExecutionResult(
                execution_id=request.execution_id,
                step_id=request.step_id,
                tool_name=request.tool_name,
                status=ToolRunStatus.ERROR,
                error=ExecutionError(
                    error_code="PHASE_NOT_ALLOWED",
                    error_type=ExecutionErrorType.VALIDATION,
                    message=(
                        f"Tool '{request.tool_name}' is not permitted in phase "
                        f"{current_phase.value}"
                    ),
                    recoverable=True,
                ),
            )

        if (
            not skip_stage_check
            and self._coverage_gate is not None
            and current_phase == AuditPhase.VERIFY
            and request.hypothesis_id is not None
        ):
            allowed, reason = await self._coverage_gate.check_stage_allowed(
                request.hypothesis_id,
                tool_spec,
            )
            if not allowed:
                return ExecutionResult(
                    execution_id=request.execution_id,
                    step_id=request.step_id,
                    tool_name=request.tool_name,
                    status=ToolRunStatus.ERROR,
                    error=ExecutionError(
                        error_code="STAGE_ORDER_VIOLATION",
                        error_type=ExecutionErrorType.VALIDATION,
                        message=reason,
                        recoverable=True,
                    ),
                )

        args_hash = compute_args_hash(request.parameters)
        target_location = _extract_target_location(request.parameters)
        effective_epoch = self._effective_epoch_for_location(target_location)
        cache_key = (
            request.audit_id,
            request.tool_name,
            args_hash,
            effective_epoch,
            request.hypothesis_id or "",
        )

        db_count = self._store.count_duplicate_calls(
            self._project_id,
            request.audit_id,
            request.tool_name,
            args_hash,
            effective_epoch,
            hypothesis_id=request.hypothesis_id,
        )
        prior_count = max(db_count, self._epoch_call_counts[cache_key])

        server_name, raw_tool_name = (
            request.tool_name.split(".", 1)
            if "." in request.tool_name
            else ("unknown", request.tool_name)
        )

        # Stuck hard-block once duplicate calls in the same epoch reached threshold
        if prior_count >= self._stuck_threshold:
            msg = (
                f"Stuck detected: '{request.tool_name}' invoked {prior_count + 1} times with "
                f"identical arguments in workspace_epoch={self._workspace_epoch}"
            )
            if self._trace_logger is not None:
                self._trace_logger.log_mcp_call(
                    audit_id=request.audit_id,
                    phase=current_phase.value if current_phase else None,
                    step_id=request.step_id,
                    server=server_name,
                    tool=raw_tool_name,
                    tool_version=tool_spec.server_version,
                    args_hash=args_hash,
                    workspace_epoch=self._workspace_epoch,
                    hypothesis_id=request.hypothesis_id,
                    status=ToolRunStatus.FAILED.value,
                    duration_ms=0,
                    cached=False,
                    error_code="STUCK_DUPLICATE_CALL",
                )
            return ExecutionResult(
                execution_id=request.execution_id,
                step_id=request.step_id,
                tool_name=request.tool_name,
                status=ToolRunStatus.FAILED,
                error=ExecutionError(
                    error_code="STUCK_DUPLICATE_CALL",
                    error_type=ExecutionErrorType.VALIDATION,
                    message=msg,
                    recoverable=True,
                ),
            )

        # Read-only cache lookup keyed by (server.tool, args_hash, effective_epoch) (ADR D7)
        if tool_spec.read_only_hint:
            cached = self._store.lookup_cache(
                self._project_id,
                request.audit_id,
                request.tool_name,
                args_hash,
                effective_epoch,
            )
            if cached is not None:
                bound_run = cached.tool_run
                if (
                    request.hypothesis_id is not None
                    and cached.tool_run.hypothesis_id != request.hypothesis_id
                ):
                    bound_run = cached.tool_run.model_copy(
                        update={
                            "run_id": new_run_id(),
                            "hypothesis_id": request.hypothesis_id,
                            "target_location": target_location or cached.tool_run.target_location,
                            "duration_ms": 0,
                        }
                    )
                    self._store.save_tool_run(
                        self._project_id,
                        request.audit_id,
                        bound_run,
                        output_data=cached.output_data,
                    )

                new_count = prior_count + 1
                self._epoch_call_counts[cache_key] = new_count
                stuck_detected = new_count >= self._stuck_threshold

                if self._trace_logger is not None:
                    self._trace_logger.log_mcp_call(
                        audit_id=request.audit_id,
                        phase=current_phase.value if current_phase else None,
                        step_id=request.step_id,
                        server=server_name,
                        tool=raw_tool_name,
                        tool_version=bound_run.tool_version,
                        args_hash=args_hash,
                        workspace_epoch=effective_epoch,
                        hypothesis_id=request.hypothesis_id,
                        status=bound_run.status.value,
                        duration_ms=0,
                        resource_uri=bound_run.resource_uri,
                        sha256=bound_run.sha256,
                        cached=True,
                    )

                return ExecutionResult(
                    execution_id=request.execution_id,
                    step_id=request.step_id,
                    tool_name=request.tool_name,
                    status=bound_run.status,
                    tool_run=bound_run,
                    output=ToolOutput(
                        data=cached.output_data,
                        metadata={
                            "cached": True,
                            "stuck_detected": stuck_detected,
                            "duplicate_count": new_count,
                        },
                        resource_uri=bound_run.resource_uri,
                        sha256=bound_run.sha256,
                    ),
                    duration_ms=0,
                )

        # Cache miss or write/dynamic tool -> invoke isolated MCP server via Hub
        result = await self._hub.call_tool(
            request.tool_name,
            request.parameters,
            hypothesis_id=request.hypothesis_id,
            workspace_epoch=effective_epoch,
        )
        new_count = prior_count + 1
        self._epoch_call_counts[cache_key] = new_count

        if result.tool_run is not None:
            result.tool_run.args_hash = args_hash
            if result.tool_run.target_location is None:
                if target_location is not None:
                    result.tool_run.target_location = target_location
                elif result.output is not None and isinstance(result.output.data, dict):
                    for key in ("relative_path", "poc_path", "file", "file_path"):
                        raw = result.output.data.get(key)
                        if isinstance(raw, str) and raw.strip():
                            result.tool_run.target_location = CodeLocation(file=raw.strip())
                            break
            self._store.save_tool_run(
                self._project_id,
                request.audit_id,
                result.tool_run,
                output_data=result.output.data if result.output else None,
            )

        if result.output is not None and new_count >= self._stuck_threshold:
            result.output.metadata["stuck_detected"] = True
            result.output.metadata["duplicate_count"] = new_count

        if self._trace_logger is not None:
            self._trace_logger.log_mcp_call(
                audit_id=request.audit_id,
                phase=current_phase.value if current_phase else None,
                step_id=request.step_id,
                server=server_name,
                tool=raw_tool_name,
                tool_version=(
                    result.tool_run.tool_version
                    if result.tool_run is not None
                    else tool_spec.server_version
                ),
                args_hash=args_hash,
                workspace_epoch=self._workspace_epoch,
                hypothesis_id=request.hypothesis_id,
                status=result.status.value,
                duration_ms=result.duration_ms,
                resource_uri=result.tool_run.resource_uri if result.tool_run else None,
                sha256=result.tool_run.sha256 if result.tool_run else None,
                cached=False,
                error_code=result.error.error_code if result.error else None,
            )

        # Separate epoch invalidation: isolated `test/veriagent_poc/` writes only bump poc_epoch
        # so read-only caches for immutable `src/` contracts stay valid across PoC iterations.
        mutation = _classify_solidity_mutation(tool_spec, request, result)
        if mutation == "source":
            self._workspace_epoch += 1
        elif mutation == "poc_only":
            self._poc_epoch += 1

        return result
