"""ModeController for AUTONOMOUS and interactive REPL operation modes (ADR D10, D12)."""

from __future__ import annotations

import json
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from veriagent.core.agent_loop import AgentLoop, extract_evidence_from_result
from veriagent.core.context_manager import ContextManager
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.interfaces import IApprovalPolicy, IToolCatalog
from veriagent.core.orchestrator import Orchestrator
from veriagent.memory.project_store import FileSyncReport, ProjectStore
from veriagent.schemas import (
    ApprovalStatus,
    AuditPhase,
    AuditSessionOutput,
    AuditTaskRequest,
    CodeLocation,
    ContextUpdateRequest,
    ExecutionRequest,
    OperationMode,
    PlanStep,
    SessionStatus,
    VulnerabilityHypothesis,
    VulnerabilityType,
)


class ReplCommandResult(BaseModel):
    command: str
    output: str
    should_exit: bool = False
    data: dict[str, Any] = Field(default_factory=dict)


class ModeController:
    """Drives AgentLoop in AUTONOMOUS or interactive REPL mode."""

    def __init__(
        self,
        *,
        agent_loop: AgentLoop,
        orchestrator: Orchestrator,
        coverage_gate: CoverageGate,
        catalog: IToolCatalog,
        store: ProjectStore,
        project_id: str,
        approval_policy: IApprovalPolicy,
        workspace_root: Path | None = None,
        context_manager: ContextManager | None = None,
    ) -> None:
        self._agent_loop = agent_loop
        self._orchestrator = orchestrator
        self._coverage_gate = coverage_gate
        self._catalog = catalog
        self._store = store
        self._project_id = project_id
        self._approval_policy = approval_policy
        self._workspace_root = Path(workspace_root) if workspace_root is not None else None
        self._context_manager = context_manager
        self._pending_feedback: str | None = None

    def _sync_workspace_files(self) -> FileSyncReport | None:
        """Re-hash `.sol` files to detect mid-session edits and mark affected hypotheses STALE."""
        if self._workspace_root is None:
            return None
        report = self._store.sync_project_files(self._project_id, self._workspace_root)
        if report.modified or report.deleted:
            new_epoch = self._orchestrator.bump_workspace_epoch()
            self._agent_loop.state.workspace_epoch = new_epoch
        return report

    async def run(
        self,
        request: AuditTaskRequest,
        *,
        input_fn: Callable[[str], str] | None = None,
        output_fn: Callable[[str], None] | None = None,
    ) -> AuditSessionOutput:
        if request.operation_mode == OperationMode.AUTONOMOUS:
            return await self._agent_loop.start_audit(request)

        reader = input_fn or input
        writer = output_fn or print
        self._agent_loop.reset_state(AuditPhase.SCOPING)
        self._sync_workspace_files()

        while True:
            try:
                line = reader(f"veriagent[{self._agent_loop.state.current_phase.value}]> ")
            except EOFError:
                break
            res = await self.handle_repl_command(request, line)
            if res.output:
                writer(res.output)
            if res.should_exit:
                break

        return self._agent_loop.finalize_report(
            request.audit_id,
            status=SessionStatus.COMPLETED,
            termination_reason="REPL session concluded",
        )

    async def handle_repl_command(
        self,
        request: AuditTaskRequest,
        raw_line: str,
    ) -> ReplCommandResult:
        line = raw_line.strip()
        if not line:
            return ReplCommandResult(command="noop", output="")

        if not line.startswith("/"):
            outcome = await self._agent_loop.run_single_turn(
                request.audit_id,
                request.budget_config,
                scope=request.scope,
                objective=request.objective,
                execution_feedback=self._pending_feedback,
                user_instruction=line,
            )
            self._pending_feedback = outcome.feedback
            return ReplCommandResult(
                command="instruction",
                output=outcome.feedback or f"Executed {outcome.steps_executed} step(s).",
                data=outcome.model_dump(mode="json"),
            )

        if line in {"/quit", "/exit"}:
            return ReplCommandResult(
                command="exit",
                output="Exiting REPL session.",
                should_exit=True,
            )

        if line == "/report":
            self._sync_workspace_files()
            summary = self._agent_loop.finalize_report(request.audit_id)
            return ReplCommandResult(
                command="/report",
                output=(
                    f"Report finalized: {len(summary.findings)} finding(s), "
                    f"tokens={self._agent_loop.total_tokens}"
                ),
                should_exit=True,
                data=summary.model_dump(mode="json"),
            )

        if line == "/status":
            sync_report = self._sync_workspace_files()
            hyps = self._store.list_hypotheses(self._project_id)
            cov_map: dict[str, Any] = {}
            for h in hyps:
                rep = await self._coverage_gate.check(h.hypothesis_id)
                cov_map[h.hypothesis_id] = {
                    "status": h.status.value,
                    "complete": rep.complete,
                    "missing": rep.missing_tools,
                }
            state = self._agent_loop.state
            stale_count = sum(1 for h in hyps if h.status.value == "STALE")
            msg = (
                f"phase={state.current_phase.value} steps={state.executed_steps} "
                f"epoch={self._orchestrator.workspace_epoch} "
                f"tokens={self._agent_loop.total_tokens} "
                f"cost=${self._agent_loop.total_cost_usd:.4f} "
                f"hypotheses={len(hyps)} stale={stale_count}"
            )
            status_data: dict[str, Any] = {
                "phase": state.current_phase.value,
                "executed_steps": state.executed_steps,
                "workspace_epoch": self._orchestrator.workspace_epoch,
                "total_tokens": self._agent_loop.total_tokens,
                "total_cost_usd": self._agent_loop.total_cost_usd,
                "stale_count": stale_count,
                "coverage": cov_map,
            }
            if sync_report is not None:
                status_data["file_sync"] = sync_report.model_dump(mode="json")
            return ReplCommandResult(
                command="/status",
                output=msg,
                data=status_data,
            )

        if line == "/scope" or line.startswith("/scope "):
            parts = shlex.split(line)
            if len(parts) > 1:
                request.scope = parts[1:]
                outcome = await self._agent_loop.run_single_turn(
                    request.audit_id,
                    request.budget_config,
                    scope=request.scope,
                    objective=request.objective,
                    execution_feedback=self._pending_feedback,
                    user_instruction=f"Focus audit scope on: {', '.join(request.scope)}",
                )
                self._pending_feedback = outcome.feedback
                return ReplCommandResult(
                    command="/scope",
                    output=f"Scope set to {request.scope}. {outcome.feedback or ''}".strip(),
                    data={"scope": request.scope, "outcome": outcome.model_dump(mode="json")},
                )
            return ReplCommandResult(
                command="/scope",
                output=f"Current scope: {request.scope}",
                data={"scope": request.scope},
            )

        if line == "/hypo" or line.startswith("/hypo "):
            self._sync_workspace_files()
            return await self._handle_hypo_command(request, line)

        if line == "/verify" or line.startswith("/verify "):
            self._sync_workspace_files()
            parts = shlex.split(line)
            if len(parts) < 2:
                return ReplCommandResult(
                    command="/verify",
                    output="Usage: /verify <hypothesis_id>",
                )
            hyp_id = parts[1]
            self._agent_loop.set_phase(AuditPhase.VERIFY)
            outcome = await self._agent_loop.run_single_turn(
                request.audit_id,
                request.budget_config,
                scope=request.scope,
                objective=request.objective,
                execution_feedback=self._pending_feedback,
                focus_hypothesis_id=hyp_id,
                user_instruction=f"Verify hypothesis {hyp_id}",
            )
            self._pending_feedback = outcome.feedback
            return ReplCommandResult(
                command="/verify",
                output=outcome.feedback or f"Verified turn for {hyp_id}.",
                data=outcome.model_dump(mode="json"),
            )

        if line == "/run" or line.startswith("/run "):
            return await self._handle_run_command(request, line)

        return ReplCommandResult(
            command="unknown",
            output=f"Unknown command: {line}",
        )

    async def _handle_hypo_command(
        self,
        request: AuditTaskRequest,
        line: str,
    ) -> ReplCommandResult:
        rest = line[len("/hypo") :].strip()
        if not rest or rest == "list":
            hyps = self._store.list_hypotheses(self._project_id)
            lines = [
                f"{h.hypothesis_id}: {h.vulnerability_type.value} "
                f"[{h.status.value}] ({h.target_location.file})"
                for h in hyps
            ]
            return ReplCommandResult(
                command="/hypo list",
                output="\n".join(lines) if lines else "No hypotheses recorded.",
                data={"hypotheses": [h.model_dump(mode="json") for h in hyps]},
            )

        if rest.startswith("add "):
            body = rest[len("add ") :].strip()
            if "--" in body:
                left, trigger = body.split("--", 1)
                trigger = trigger.strip()
            else:
                left, trigger = body, "Auditor-added hypothesis"
            tokens = shlex.split(left)
            if len(tokens) < 2:
                return ReplCommandResult(
                    command="/hypo add",
                    output="Usage: /hypo add <VULN_TYPE> <file> [function] -- <trigger>",
                )
            try:
                vtype = VulnerabilityType(tokens[0].upper())
            except ValueError:
                return ReplCommandResult(
                    command="/hypo add",
                    output=f"Invalid vulnerability type '{tokens[0]}'",
                )
            loc = CodeLocation(
                file=tokens[1],
                function=tokens[2] if len(tokens) >= 3 else None,
            )
            hyp = VulnerabilityHypothesis(
                vulnerability_type=vtype,
                target_location=loc,
                trigger_condition=trigger or "Auditor-added hypothesis",
            )
            self._store.save_hypothesis(self._project_id, request.audit_id, hyp)
            return ReplCommandResult(
                command="/hypo add",
                output=f"Added {hyp.hypothesis_id} ({vtype.value} @ {loc.file})",
                data={"hypothesis_id": hyp.hypothesis_id},
            )

        return ReplCommandResult(
            command="/hypo",
            output="Usage: /hypo list | /hypo add <VULN_TYPE> <file> [function] -- <trigger>",
        )

    async def _handle_run_command(
        self,
        request: AuditTaskRequest,
        line: str,
    ) -> ReplCommandResult:
        """Route REPL `/run <server.tool> <json_args>` strictly through Orchestrator (ADR D10)."""
        body = line[len("/run") :].strip()
        parts = body.split(None, 1)
        if not parts:
            return ReplCommandResult(
                command="/run",
                output="Usage: /run <server.tool> <json_args>",
            )
        tool_name = parts[0]
        raw_json = parts[1] if len(parts) > 1 else "{}"
        try:
            args = json.loads(raw_json)
            if not isinstance(args, dict):
                raise ValueError("Arguments JSON must be an object")
        except (json.JSONDecodeError, ValueError) as exc:
            return ReplCommandResult(
                command="/run",
                output=f"Invalid JSON arguments: {exc}",
            )

        spec = await self._catalog.get_tool(tool_name)
        if spec is None:
            return ReplCommandResult(
                command="/run",
                output=f"Unknown tool '{tool_name}'",
                data={"error_code": "TOOL_NOT_FOUND"},
            )

        step = PlanStep(
            description=f"Manual REPL /run {tool_name}",
            tool_name=tool_name,
            parameters=args,
            hypothesis_id=args.get("hypothesis_id"),
        )
        decision = await self._approval_policy.approve(step, spec)
        if decision.status == ApprovalStatus.DENIED:
            feedback = decision.feedback or "Auditor denied /run command"
            self._pending_feedback = (
                f"REPL /run '{tool_name}' was DENIED: {feedback}. Re-plan accordingly."
            )
            return ReplCommandResult(
                command="/run",
                output=f"DENIED: {feedback}",
                data={"denied": True, "feedback": feedback},
            )

        exec_res = await self._orchestrator.execute(
            ExecutionRequest(
                audit_id=request.audit_id,
                step_id=step.step_id,
                tool_name=tool_name,
                parameters=args,
                hypothesis_id=step.hypothesis_id,
            )
        )
        hyp_obj = self._store.get_hypothesis(step.hypothesis_id) if step.hypothesis_id else None
        fallback_loc = hyp_obj.target_location if hyp_obj is not None else None
        evs = extract_evidence_from_result(exec_res, spec, fallback_location=fallback_loc)
        if evs:
            exec_res.evidence = evs
        if self._context_manager is not None:
            await self._context_manager.update_context(
                ContextUpdateRequest(
                    audit_id=request.audit_id,
                    step_id=step.step_id,
                    execution_result=exec_res,
                )
            )
        elif evs:
            hyp_ids = [step.hypothesis_id] if step.hypothesis_id else []
            for ev in evs:
                self._store.save_evidence(
                    self._project_id,
                    request.audit_id,
                    ev,
                    hypothesis_ids=hyp_ids,
                )
        return ReplCommandResult(
            command="/run",
            output=f"{tool_name} -> {exec_res.status.value}",
            data=exec_res.model_dump(mode="json"),
        )
