"""AgentLoop: 5-phase state machine and Plan-Act-Observe-Reflect loop (ADR D2, D3, D4, D7).

Code owns all phase transitions, ICoverageGate checks, rule-based Reflection, budget
limits, and deterministic VerdictEngine conclusions. Contains zero hard-coded tool names.
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from pydantic import BaseModel, Field

from veriagent.core.context_manager import ContextManager, _location_matches_targets
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.interfaces import IApprovalPolicy, IPlanning, IToolCatalog
from veriagent.core.orchestrator import Orchestrator
from veriagent.core.verdict_engine import VerdictDecision, VerdictEngine
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.schemas import (
    ApprovalStatus,
    AuditFinding,
    AuditPhase,
    AuditSessionOutput,
    AuditTaskRequest,
    BudgetConfig,
    CodeLocation,
    ContextUpdateRequest,
    Evidence,
    EvidenceType,
    ExecutionRequest,
    ExecutionResult,
    HypothesisStatus,
    LoopStage,
    LoopState,
    PlanningRequest,
    PlanStatus,
    PlanStep,
    SessionStatus,
    ToolCapability,
    ToolRunStatus,
    ToolSpec,
    VulnerabilityHypothesis,
    assess_impact_likelihood,
    recommendation_for,
)

_NEXT_PHASE: dict[AuditPhase, AuditPhase] = {
    AuditPhase.SCOPING: AuditPhase.RECON,
    AuditPhase.RECON: AuditPhase.HYPOTHESIS,
    AuditPhase.HYPOTHESIS: AuditPhase.VERIFY,
    AuditPhase.VERIFY: AuditPhase.REPORT,
}


class TurnOutcome(BaseModel):
    phase: AuditPhase
    steps_executed: int = 0
    denied: bool = False
    replan_required: bool = False
    phase_transitioned_to: AuditPhase | None = None
    concluded_hypotheses: list[str] = Field(default_factory=list)
    feedback: str | None = None


def extract_evidence_from_result(
    result: ExecutionResult,
    spec: ToolSpec | None,
    fallback_location: CodeLocation | None = None,
) -> list[Evidence]:
    """Generically derive Evidence records from MCP output based on ToolCapability."""
    if result.evidence:
        return list(result.evidence)
    if (
        result.status != ToolRunStatus.OK
        or result.tool_run is None
        or result.output is None
        or spec is None
    ):
        return []

    data = result.output.data
    loc = result.tool_run.target_location or fallback_location or CodeLocation(file="unknown")
    cap = spec.meta.capability
    extracted: list[Evidence] = []

    if cap == ToolCapability.DYNAMIC and (
        "passed" in data or "reverted_at_guard" in data or "guard_proved" in data
    ):
        extracted.append(
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool=result.tool_name,
                run_id=result.tool_run.run_id,
                location=loc,
                content=dict(data),
                resource_uri=result.tool_run.resource_uri,
                sha256=result.tool_run.sha256,
            )
        )
    elif cap == ToolCapability.FUZZ and ("violated" in data or "counterexample" in data):
        extracted.append(
            Evidence(
                evidence_type=EvidenceType.FUZZ_COUNTEREXAMPLE,
                source_tool=result.tool_name,
                run_id=result.tool_run.run_id,
                location=loc,
                content=dict(data),
                resource_uri=result.tool_run.resource_uri,
                sha256=result.tool_run.sha256,
            )
        )
    elif cap == ToolCapability.STRUCTURE and (
        "reachable_from_public" in data or "auth_verdict" in data or "guard_proved" in data
    ):
        extracted.append(
            Evidence(
                evidence_type=EvidenceType.CODE_TRACE,
                source_tool=result.tool_name,
                run_id=result.tool_run.run_id,
                location=loc,
                content=dict(data),
                resource_uri=result.tool_run.resource_uri,
                sha256=result.tool_run.sha256,
            )
        )
    elif cap == ToolCapability.STATIC and (
        bool(data.get("findings"))
        or bool(data.get("matched_count"))
        or data.get("line_verified") is True
        or "guard_proved" in data
    ):
        payload = dict(data)
        payload.setdefault("line_verified", True)
        extracted.append(
            Evidence(
                evidence_type=EvidenceType.STATIC_ALERT,
                source_tool=result.tool_name,
                run_id=result.tool_run.run_id,
                location=loc,
                content=payload,
                resource_uri=result.tool_run.resource_uri,
                sha256=result.tool_run.sha256,
            )
        )

    return extracted


class AgentLoop:
    """5-phase audit state machine and Plan-Act-Observe-Reflect orchestrator."""

    def __init__(
        self,
        *,
        planner: IPlanning,
        orchestrator: Orchestrator,
        coverage_gate: CoverageGate,
        verdict_engine: VerdictEngine,
        context_manager: ContextManager,
        catalog: IToolCatalog,
        store: ProjectStore,
        project_id: str,
        approval_policy: IApprovalPolicy,
        trace_logger: TraceLogger | None = None,
        bootstrap_scoping: bool = False,
    ) -> None:
        self._planner = planner
        self._orchestrator = orchestrator
        self._coverage_gate = coverage_gate
        self._verdict_engine = verdict_engine
        self._context_manager = context_manager
        self._catalog = catalog
        self._store = store
        self._project_id = project_id
        self._approval_policy = approval_policy
        self._trace_logger = trace_logger
        self._bootstrap_scoping = bootstrap_scoping

        self._state = LoopState()
        self._total_tokens = 0
        self._total_cost_usd = 0.0
        self._verified_count = 0
        self._verify_non_poc_steps = 0
        self._pending_poc_path: str | None = None
        self._poc_repair_counts: dict[str, int] = defaultdict(int)
        self._corroborated_hypotheses: set[str] = set()
        self._verdicts: dict[str, VerdictDecision] = {}

    @property
    def state(self) -> LoopState:
        return self._state

    @property
    def total_tokens(self) -> int:
        return self._total_tokens

    @property
    def total_cost_usd(self) -> float:
        return self._total_cost_usd

    @property
    def verdicts(self) -> dict[str, VerdictDecision]:
        return dict(self._verdicts)

    def reset_state(self, phase: AuditPhase = AuditPhase.SCOPING) -> None:
        self._state = LoopState(current_phase=phase, loop_stage=LoopStage.PLANNING)
        self._total_tokens = 0
        self._total_cost_usd = 0.0
        self._verified_count = 0
        self._verify_non_poc_steps = 0
        self._pending_poc_path = None
        self._poc_repair_counts.clear()
        self._corroborated_hypotheses.clear()
        self._verdicts.clear()

    def set_phase(self, phase: AuditPhase) -> None:
        self._state.current_phase = phase

    def _mark_remaining_unverified(self, reason: str) -> None:
        remaining = self._store.list_hypotheses(
            self._project_id,
            statuses={
                HypothesisStatus.OPEN,
                HypothesisStatus.IN_PROGRESS,
                HypothesisStatus.STALE,
            },
        )
        for hyp in remaining:
            if hyp.status in {HypothesisStatus.OPEN, HypothesisStatus.STALE}:
                self._store.update_hypothesis_status(
                    hyp.hypothesis_id,
                    HypothesisStatus.IN_PROGRESS,
                )
            self._store.update_hypothesis_status(
                hyp.hypothesis_id,
                HypothesisStatus.UNVERIFIED,
                unverified_reason=reason,
            )

    def _budget_exhausted_reason(
        self,
        budget: BudgetConfig,
        started_at: float,
    ) -> str | None:
        if self._state.executed_steps >= budget.max_steps:
            return f"BUDGET_EXCEEDED: max_steps={budget.max_steps}"
        if (time.monotonic() - started_at) >= budget.max_duration_s:
            return f"BUDGET_EXCEEDED: max_duration_s={budget.max_duration_s}"
        if self._total_tokens >= budget.max_tokens:
            return f"BUDGET_EXCEEDED: max_tokens={budget.max_tokens}"
        if self._total_cost_usd >= budget.max_cost_usd:
            return f"BUDGET_EXCEEDED: max_cost_usd={budget.max_cost_usd}"
        return None

    async def _run_scoping_bootstrap(
        self,
        request: AuditTaskRequest,
    ) -> tuple[int, str | None]:
        """Deterministically execute SCOPING via MCP catalog schemas without spending LLM calls.

        Discovers SCOPING tools purely from `IToolCatalog` metadata and JSON Schema parameter
        names (zero hard-coded tool names): project lister (`root_dir`), file reader (`file_path`),
        and build checker (`project_root`, non-read-only STRUCTURE).
        """
        budget = request.budget_config
        scoping_tools = await self._catalog.list_tools(phase=AuditPhase.SCOPING)
        if not scoping_tools:
            return (0, None)

        lister_spec: ToolSpec | None = None
        reader_spec: ToolSpec | None = None
        builder_spec: ToolSpec | None = None
        for spec in scoping_tools:
            props = spec.input_schema.get("properties", {})
            if not isinstance(props, dict):
                props = {}
            if spec.read_only_hint and "root_dir" in props and lister_spec is None:
                lister_spec = spec
            elif spec.read_only_hint and "file_path" in props and reader_spec is None:
                reader_spec = spec
            elif (
                not spec.read_only_hint
                and spec.meta.capability == ToolCapability.STRUCTURE
                and "project_root" in props
                and builder_spec is None
            ):
                builder_spec = spec

        async def _exec_bootstrap_step(
            spec: ToolSpec,
            params: dict[str, Any],
            desc: str,
        ) -> ExecutionResult | None:
            if self._state.executed_steps >= budget.max_steps:
                return None
            step = PlanStep(description=desc, tool_name=spec.full_name, parameters=params)
            decision = await self._approval_policy.approve(step, spec)
            if decision.status == ApprovalStatus.DENIED:
                return None
            self._state.current_step_id = step.step_id
            self._state.loop_stage = LoopStage.ACTING
            res = await self._orchestrator.execute(
                ExecutionRequest(
                    audit_id=request.audit_id,
                    step_id=step.step_id,
                    tool_name=spec.full_name,
                    parameters=params,
                ),
                current_phase=AuditPhase.SCOPING,
            )
            self._state.executed_steps += 1
            self._state.phase_steps[AuditPhase.SCOPING] = (
                self._state.phase_steps.get(AuditPhase.SCOPING, 0) + 1
            )
            self._state.workspace_epoch = self._orchestrator.workspace_epoch
            self._state.loop_stage = LoopStage.OBSERVING
            evs = extract_evidence_from_result(res, spec)
            if evs:
                res.evidence = evs
            await self._context_manager.update_context(
                ContextUpdateRequest(
                    audit_id=request.audit_id,
                    step_id=step.step_id,
                    execution_result=res,
                )
            )
            return res

        steps_done = 0
        discovered_files: list[str] = []

        if lister_spec is not None:
            list_res = await _exec_bootstrap_step(
                lister_spec,
                {"root_dir": "."},
                "Bootstrap project file discovery",
            )
            if list_res is not None:
                steps_done += 1
                data = (
                    list_res.output.data
                    if list_res.output and isinstance(list_res.output.data, dict)
                    else {}
                )
                raw_files = data.get("solidity_files")
                if isinstance(raw_files, list):
                    discovered_files = [str(f) for f in raw_files if isinstance(f, str)]

        if reader_spec is not None:
            files_to_read: list[str] = []
            if request.scope:
                for target in request.scope:
                    norm_t = target.replace("\\", "/").strip().lstrip("./")
                    matched = [
                        f
                        for f in discovered_files
                        if f == norm_t
                        or f.endswith(f"/{norm_t}")
                        or f.rsplit("/", 1)[-1].lower() == norm_t.rsplit("/", 1)[-1].lower()
                    ]
                    if matched:
                        for m in matched:
                            if m not in files_to_read:
                                files_to_read.append(m)
                    elif norm_t.endswith(".sol") and norm_t not in files_to_read:
                        files_to_read.append(norm_t)
            else:
                files_to_read = discovered_files[:3]

            read_props = reader_spec.input_schema.get("properties", {})
            for fpath in files_to_read[:4]:
                rparams: dict[str, Any] = {"file_path": fpath}
                if isinstance(read_props, dict) and "start_line" in read_props:
                    rparams["start_line"] = 1
                if isinstance(read_props, dict) and "end_line" in read_props:
                    rparams["end_line"] = 250
                r_res = await _exec_bootstrap_step(
                    reader_spec,
                    rparams,
                    f"Bootstrap read target source {fpath}",
                )
                if r_res is not None:
                    steps_done += 1

        if builder_spec is not None:
            b_res = await _exec_bootstrap_step(
                builder_spec,
                {"project_root": "."},
                "Bootstrap initial project compilation check",
            )
            if b_res is not None:
                steps_done += 1

        if steps_done > 0:
            self._state.current_phase = AuditPhase.RECON
            self._verify_non_poc_steps = 0
            self._pending_poc_path = None
            scope_note = (
                f" Focus strictly on in-scope targets: {', '.join(request.scope)}."
                if request.scope
                else ""
            )
            return (
                steps_done,
                f"SCOPING bootstrap completed ({steps_done} deterministic steps; 0 LLM calls); "
                f"advanced to RECON.{scope_note}",
            )
        return (0, None)

    async def _ensure_recon_static_scan_before_exit(
        self,
        request: AuditTaskRequest,
    ) -> int:
        """Before RECON cap forces exit, ensure project-level STATIC tools executed once."""
        budget = request.budget_config
        if self._state.executed_steps >= budget.max_steps:
            return 0
        recon_tools = await self._catalog.list_tools(phase=AuditPhase.RECON)
        runs = self._store.list_tool_runs(self._project_id, audit_id=request.audit_id)
        completed = {
            r.full_tool_name
            for r in runs
            if r.status in {ToolRunStatus.OK, ToolRunStatus.NOT_APPLICABLE}
        }
        executed = 0
        for spec in recon_tools:
            if (
                spec.meta.capability != ToolCapability.STATIC
                or not spec.read_only_hint
                or spec.full_name in completed
            ):
                continue
            props = spec.input_schema.get("properties", {})
            if not isinstance(props, dict) or "target_path" not in props:
                continue
            if self._state.executed_steps >= budget.max_steps:
                break
            params: dict[str, Any] = {"target_path": "."}
            if request.scope and "scope_files" in props:
                params["scope_files"] = list(request.scope)
            step = PlanStep(
                description=f"Auto-run required RECON static tool {spec.full_name}",
                tool_name=spec.full_name,
                parameters=params,
            )
            decision = await self._approval_policy.approve(step, spec)
            if decision.status == ApprovalStatus.DENIED:
                continue
            res = await self._orchestrator.execute(
                ExecutionRequest(
                    audit_id=request.audit_id,
                    step_id=step.step_id,
                    tool_name=spec.full_name,
                    parameters=params,
                ),
                current_phase=AuditPhase.RECON,
            )
            self._state.executed_steps += 1
            self._state.phase_steps[AuditPhase.RECON] = (
                self._state.phase_steps.get(AuditPhase.RECON, 0) + 1
            )
            evs = extract_evidence_from_result(res, spec)
            if evs:
                res.evidence = evs
            await self._context_manager.update_context(
                ContextUpdateRequest(
                    audit_id=request.audit_id,
                    step_id=step.step_id,
                    execution_result=res,
                )
            )
            executed += 1
        return executed

    async def start_audit(self, request: AuditTaskRequest) -> AuditSessionOutput:
        """Run full autonomous 5-phase audit loop under BudgetConfig."""
        self.reset_state(AuditPhase.SCOPING)
        started_at = time.monotonic()
        budget = request.budget_config
        feedback: str | None = None
        consecutive_noops = 0
        consecutive_denials = 0
        max_denials = max(budget.max_plan_retries, 1)

        if self._bootstrap_scoping and self._state.current_phase == AuditPhase.SCOPING:
            _, bootstrap_fb = await self._run_scoping_bootstrap(request)
            if bootstrap_fb:
                feedback = bootstrap_fb

        while self._state.current_phase != AuditPhase.REPORT:
            exhausted = self._budget_exhausted_reason(budget, started_at)
            if exhausted is not None:
                self._mark_remaining_unverified(exhausted)
                return self.finalize_report(
                    request.audit_id,
                    status=SessionStatus.PARTIAL_STOPPED,
                    termination_reason=exhausted,
                )

            cur_phase = self._state.current_phase
            phase_limit = budget.max_steps_per_phase.get(cur_phase, budget.max_steps)
            if self._state.phase_steps.get(cur_phase, 0) >= phase_limit:
                if cur_phase == AuditPhase.VERIFY:
                    reason = f"PHASE_BUDGET_EXCEEDED: {cur_phase.value} >= {phase_limit}"
                    self._mark_remaining_unverified(reason)
                    return self.finalize_report(
                        request.audit_id,
                        status=SessionStatus.PARTIAL_STOPPED,
                        termination_reason=reason,
                    )
                if cur_phase == AuditPhase.RECON and self._bootstrap_scoping:
                    await self._ensure_recon_static_scan_before_exit(request)
                next_phase = _NEXT_PHASE[cur_phase]
                self._state.current_phase = next_phase
                self._verify_non_poc_steps = 0
                self._pending_poc_path = None
                self._context_manager.compact_history_on_phase_transition(
                    request.audit_id,
                    previous_phase=cur_phase,
                    new_phase=next_phase,
                )
                scope_note = (
                    f" Focus strictly on in-scope targets: {', '.join(request.scope)}."
                    if request.scope
                    else ""
                )
                feedback = (
                    f"Phase {cur_phase.value} step cap ({phase_limit}) reached; "
                    f"advanced to {next_phase.value}.{scope_note}"
                )
                consecutive_noops = 0
                continue

            outcome = await self.run_single_turn(
                request.audit_id,
                budget,
                scope=request.scope,
                objective=request.objective,
                execution_feedback=feedback,
            )
            feedback = outcome.feedback

            if outcome.denied:
                consecutive_denials += 1
                if consecutive_denials >= max_denials:
                    reason = "DENIED_REPLAN_LIMIT"
                    self._mark_remaining_unverified(reason)
                    return self.finalize_report(
                        request.audit_id,
                        status=SessionStatus.PARTIAL_STOPPED,
                        termination_reason=reason,
                    )
            else:
                consecutive_denials = 0

            if (
                outcome.steps_executed == 0
                and outcome.phase_transitioned_to is None
                and not outcome.denied
                and not outcome.concluded_hypotheses
            ):
                consecutive_noops += 1
                if consecutive_noops >= 3:
                    reason = "NO_PROGRESS_LIMIT"
                    self._mark_remaining_unverified(reason)
                    return self.finalize_report(
                        request.audit_id,
                        status=SessionStatus.PARTIAL_STOPPED,
                        termination_reason=reason,
                    )
            else:
                consecutive_noops = 0

        return self.finalize_report(
            request.audit_id,
            status=SessionStatus.COMPLETED,
            termination_reason="Completed all 5 audit phases",
        )

    @staticmethod
    def _prioritize_by_scope(
        hypotheses: list[VulnerabilityHypothesis],
        scope: list[str] | None,
    ) -> list[VulnerabilityHypothesis]:
        if not scope or len(hypotheses) <= 1:
            return hypotheses
        in_scope = [
            h
            for h in hypotheses
            if _location_matches_targets(
                h.target_location.file,
                h.target_location.contract,
                h.target_location.function,
                h.hypothesis_id,
                scope,
            )
        ]
        if not in_scope:
            return hypotheses
        in_scope_ids = {h.hypothesis_id for h in in_scope}
        out_of_scope = [h for h in hypotheses if h.hypothesis_id not in in_scope_ids]
        return in_scope + out_of_scope

    def _select_active_hypothesis(
        self,
        budget: BudgetConfig,
        focus_hypothesis_id: str | None,
        *,
        audit_id: str | None = None,
        scope: list[str] | None = None,
    ) -> VulnerabilityHypothesis | None:
        if focus_hypothesis_id is not None:
            hyp = self._store.get_hypothesis(focus_hypothesis_id)
            if hyp is None:
                return None
            if hyp.status == HypothesisStatus.STALE:
                return self._store.update_hypothesis_status(
                    hyp.hypothesis_id,
                    HypothesisStatus.IN_PROGRESS,
                    unverified_reason="REVERIFY_AFTER_STALE",
                    audit_id=audit_id,
                )
            if hyp.status == HypothesisStatus.OPEN:
                return self._store.update_hypothesis_status(
                    hyp.hypothesis_id,
                    HypothesisStatus.IN_PROGRESS,
                )
            return hyp

        in_prog = self._prioritize_by_scope(
            self._store.list_hypotheses(
                self._project_id,
                statuses={HypothesisStatus.IN_PROGRESS},
            ),
            scope,
        )
        if in_prog:
            return in_prog[0]

        pending = self._prioritize_by_scope(
            self._store.get_hypotheses_requiring_verification(self._project_id),
            scope,
        )
        if not pending:
            return None

        if self._verified_count >= budget.max_hypotheses_verified:
            self._mark_remaining_unverified("BUDGET_EXCEEDED: max_hypotheses_verified")
            return None

        chosen = pending[0]
        if chosen.status == HypothesisStatus.STALE:
            return self._store.update_hypothesis_status(
                chosen.hypothesis_id,
                HypothesisStatus.IN_PROGRESS,
                unverified_reason="REVERIFY_AFTER_STALE",
                audit_id=audit_id,
            )
        return self._store.update_hypothesis_status(
            chosen.hypothesis_id,
            HypothesisStatus.IN_PROGRESS,
        )

    async def _corroborate_hypothesis_static_tools(
        self,
        audit_id: str,
        hypothesis: VulnerabilityHypothesis,
    ) -> int:
        """Deterministically run read-only VERIFY static tools using cached RECON outputs.

        Discovers static verification tools dynamically from `IToolCatalog` (zero hard-coded tool
        names) so multi-engine `STATIC_ALERT` evidence is bound to `hypothesis_id` with 0 LLM
        calls, enabling code-owned `L2 + >=2 independent static engines` verdicts.
        """
        if hypothesis.hypothesis_id in self._corroborated_hypotheses:
            return 0
        self._corroborated_hypotheses.add(hypothesis.hypothesis_id)

        verify_tools = await self._catalog.list_tools(phase=AuditPhase.VERIFY)
        static_tools = [
            t
            for t in verify_tools
            if t.meta.capability == ToolCapability.STATIC and t.read_only_hint
        ]
        if not static_tools:
            return 0

        existing_hyp_runs = {
            r.full_tool_name
            for r in self._store.list_tool_runs(
                self._project_id,
                audit_id=audit_id,
                hypothesis_id=hypothesis.hypothesis_id,
            )
            if r.status in {ToolRunStatus.OK, ToolRunStatus.NOT_APPLICABLE}
        }
        recon_static_names = {
            t.full_name
            for t in await self._catalog.list_tools(phase=AuditPhase.RECON)
            if t.meta.capability == ToolCapability.STATIC
        }
        project_runs = self._store.list_tool_runs(self._project_id, audit_id=audit_id)
        cached_uri_by_server: dict[str, str] = {}
        for run in project_runs:
            if (
                run.hypothesis_id is None
                and run.status == ToolRunStatus.OK
                and run.resource_uri
                and run.full_tool_name in recon_static_names
            ):
                cached_uri_by_server[run.server] = run.resource_uri

        loc = hypothesis.target_location
        corroborated = 0
        for spec in static_tools:
            if spec.full_name in existing_hyp_runs:
                continue
            props = spec.input_schema.get("properties")
            if not isinstance(props, dict):
                continue

            params: dict[str, Any] = {}
            if "target_path" in props:
                params["target_path"] = "."
            if "file" in props:
                params["file"] = loc.file
            elif "file_path" in props:
                params["file_path"] = loc.file
            if "contract" in props and loc.contract:
                params["contract"] = loc.contract
            if "function" in props and loc.function:
                params["function"] = loc.function
            if "line_start" in props and loc.line_start is not None:
                params["line_start"] = loc.line_start
            if "line_end" in props and loc.line_end is not None:
                params["line_end"] = loc.line_end
            if "cached_resource_uri" in props and spec.server in cached_uri_by_server:
                params["cached_resource_uri"] = cached_uri_by_server[spec.server]

            required = spec.input_schema.get("required") or []
            if any(str(req) not in params for req in required):
                continue

            step = PlanStep(
                description=f"Auto-corroborate static findings for {hypothesis.hypothesis_id}",
                tool_name=spec.full_name,
                parameters=params,
                hypothesis_id=hypothesis.hypothesis_id,
            )
            decision = await self._approval_policy.approve(step, spec)
            if decision.status == ApprovalStatus.DENIED:
                continue

            exec_res = await self._orchestrator.execute(
                ExecutionRequest(
                    audit_id=audit_id,
                    step_id=step.step_id,
                    tool_name=spec.full_name,
                    parameters=params,
                    hypothesis_id=hypothesis.hypothesis_id,
                ),
                current_phase=AuditPhase.VERIFY,
                skip_stage_check=True,
            )
            evs = extract_evidence_from_result(exec_res, spec, fallback_location=loc)
            if evs:
                exec_res.evidence = evs
            await self._context_manager.update_context(
                ContextUpdateRequest(
                    audit_id=audit_id,
                    step_id=step.step_id,
                    execution_result=exec_res,
                )
            )
            corroborated += 1

        return corroborated

    async def run_single_turn(
        self,
        audit_id: str,
        budget: BudgetConfig,
        *,
        scope: list[str] | None = None,
        objective: str = "Comprehensive smart contract security audit",
        execution_feedback: str | None = None,
        user_instruction: str | None = None,
        focus_hypothesis_id: str | None = None,
    ) -> TurnOutcome:
        """Execute one Plan -> Act -> Observe -> Rule-Based Reflect cycle."""
        cur_phase = self._state.current_phase
        active_hyp: VulnerabilityHypothesis | None = None

        if cur_phase == AuditPhase.VERIFY:
            active_hyp = self._select_active_hypothesis(
                budget, focus_hypothesis_id, audit_id=audit_id, scope=scope
            )

        self._state.loop_stage = LoopStage.PLANNING
        plan_ctx: dict[str, Any] = {}
        if active_hyp is not None:
            plan_ctx["active_hypothesis_id"] = active_hyp.hypothesis_id

        available_tools = await self._catalog.list_tools(phase=cur_phase)
        if cur_phase == AuditPhase.VERIFY:
            if active_hyp is not None and active_hyp.status == HypothesisStatus.IN_PROGRESS:
                await self._corroborate_hypothesis_static_tools(audit_id, active_hyp)
                cov_now = await self._coverage_gate.check(active_hyp.hypothesis_id)
                satisfied_static = {
                    item.tool_name
                    for item in cov_now.items
                    if item.satisfied and item.capability == ToolCapability.STATIC.value
                }
                available_tools = [
                    t
                    for t in available_tools
                    if not (
                        t.meta.capability == ToolCapability.STATIC
                        and t.full_name in satisfied_static
                    )
                ]
            else:
                available_tools = [
                    t for t in available_tools if t.meta.capability != ToolCapability.STATIC
                ]
            if self._verify_non_poc_steps >= 3 or self._pending_poc_path is not None:
                poc_action_tools = [
                    t
                    for t in available_tools
                    if not t.read_only_hint
                    and t.meta.capability in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}
                ]
                if poc_action_tools:
                    available_tools = poc_action_tools
                    plan_ctx["force_poc_tools"] = True
                    plan_ctx["allowed_meta_tools"] = ["request_phase_transition"]

        planner_out = await self._planner.create_plan(
            PlanningRequest(
                audit_id=audit_id,
                phase=cur_phase,
                scope=scope or [],
                objective=objective,
                context=plan_ctx,
                available_tools=available_tools,
                execution_feedback=execution_feedback,
                user_instruction=user_instruction,
            )
        )

        usage = getattr(self._planner, "last_usage", None)
        if isinstance(usage, dict):
            self._total_tokens += int(usage.get("total_tokens", 0))
            self._total_cost_usd = round(
                self._total_cost_usd + float(usage.get("cost_usd", 0.0)),
                8,
            )

        self._state.active_plan_id = planner_out.plan.plan_id

        # Register any newly proposed hypotheses with system-generated ULIDs
        for proposal in planner_out.hypothesis_proposals:
            new_hyp = VulnerabilityHypothesis(
                vulnerability_type=proposal.vulnerability_type,
                target_location=proposal.target_location,
                trigger_condition=proposal.trigger_condition,
            )
            self._store.save_hypothesis(self._project_id, audit_id, new_hyp)

        if planner_out.plan.status == PlanStatus.INVALID:
            # If SCOPING already ran >= 1 step and LLM still replied with plain text only,
            # automatically advance SCOPING -> RECON so the session does not stall.
            if (
                cur_phase == AuditPhase.SCOPING
                and self._state.phase_steps.get(AuditPhase.SCOPING, 0) > 0
                and "Empty tool_calls" in planner_out.reasoning_thought
            ):
                self._state.current_phase = AuditPhase.RECON
                self._context_manager.compact_history_on_phase_transition(
                    audit_id,
                    previous_phase=cur_phase,
                    new_phase=AuditPhase.RECON,
                )
                return TurnOutcome(
                    phase=cur_phase,
                    steps_executed=0,
                    replan_required=False,
                    phase_transitioned_to=AuditPhase.RECON,
                    feedback=(
                        "SCOPING steps completed and LLM returned text without tool calls; "
                        "automatically transitioned SCOPING -> RECON."
                    ),
                )
            return TurnOutcome(
                phase=cur_phase,
                steps_executed=0,
                replan_required=True,
                feedback=planner_out.reasoning_thought,
            )

        # ---------------- Act + Observe + Rule-based Reflect ----------------
        steps_executed = 0
        denied = False
        replan_required = False
        feedback: str | None = None

        for step in planner_out.plan.steps:
            if self._state.executed_steps >= budget.max_steps:
                feedback = f"BUDGET_EXCEEDED: max_steps={budget.max_steps}"
                replan_required = True
                break

            self._state.current_step_id = step.step_id
            tool_spec = await self._catalog.get_tool(step.tool_name)

            if tool_spec is not None:
                decision = await self._approval_policy.approve(step, tool_spec)
                if decision.status == ApprovalStatus.DENIED:
                    denied = True
                    replan_required = True
                    reason = decision.feedback or "Rejected by user approval policy"
                    feedback = (
                        f"Action '{step.tool_name}' was DENIED: {reason}. "
                        "Re-plan with an alternative approach."
                    )
                    break

            self._state.loop_stage = LoopStage.ACTING
            candidate_hyp_id = step.hypothesis_id
            if (
                candidate_hyp_id is not None
                and self._store.get_hypothesis(candidate_hyp_id) is None
            ):
                candidate_hyp_id = None
            hyp_id = candidate_hyp_id or (active_hyp.hypothesis_id if active_hyp else None)
            params = dict(step.parameters)
            schema_props = (
                tool_spec.input_schema.get("properties", {}) if tool_spec is not None else {}
            )
            if scope and "scope_files" in schema_props and "scope_files" not in params:
                params["scope_files"] = list(scope)
            if hyp_id is not None and "hypothesis_id" in params:
                raw_param_hyp = params.get("hypothesis_id")
                if not isinstance(raw_param_hyp, str) or (
                    self._store.get_hypothesis(raw_param_hyp) is None
                ):
                    params["hypothesis_id"] = hyp_id
            step_hyp = self._store.get_hypothesis(hyp_id) if hyp_id else active_hyp
            if (
                step_hyp is not None
                and "vulnerability_type" in schema_props
                and "vulnerability_type" not in params
            ):
                params["vulnerability_type"] = step_hyp.vulnerability_type.value
            if (
                step_hyp is not None
                and step_hyp.target_location.contract
                and "target_contract" in schema_props
                and "target_contract" not in params
            ):
                params["target_contract"] = step_hyp.target_location.contract
            prev_epoch = self._orchestrator.workspace_epoch
            exec_res = await self._orchestrator.execute(
                ExecutionRequest(
                    audit_id=audit_id,
                    step_id=step.step_id,
                    tool_name=step.tool_name,
                    parameters=params,
                    hypothesis_id=hyp_id,
                ),
                current_phase=cur_phase,
            )

            steps_executed += 1
            self._state.executed_steps += 1
            self._state.phase_steps[cur_phase] = self._state.phase_steps.get(cur_phase, 0) + 1
            self._state.workspace_epoch = self._orchestrator.workspace_epoch
            epoch_bumped = self._orchestrator.workspace_epoch > prev_epoch

            self._state.loop_stage = LoopStage.OBSERVING
            fallback_loc = active_hyp.target_location if active_hyp else None
            evs = extract_evidence_from_result(exec_res, tool_spec, fallback_location=fallback_loc)
            if evs:
                exec_res.evidence = evs
            await self._context_manager.update_context(
                ContextUpdateRequest(
                    audit_id=audit_id,
                    step_id=step.step_id,
                    execution_result=exec_res,
                )
            )

            # Rule-based Reflect (ADR D4)
            self._state.loop_stage = LoopStage.REFLECTING
            exec_data = (
                exec_res.output.data
                if exec_res.output is not None and isinstance(exec_res.output.data, dict)
                else {}
            )
            ran_dynamic_exec = (
                tool_spec is not None
                and not tool_spec.read_only_hint
                and tool_spec.meta.capability in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}
                and (
                    "passed" in exec_data
                    or "exit_code" in exec_data
                    or "violated" in exec_data
                    or exec_res.status in {ToolRunStatus.FAILED, ToolRunStatus.TIMEOUT}
                )
            )
            wrote_untested_poc = (
                exec_res.status == ToolRunStatus.OK
                and not ran_dynamic_exec
                and bool(exec_data.get("poc_path") or exec_data.get("bytes_written"))
            )
            if cur_phase == AuditPhase.VERIFY:
                if ran_dynamic_exec:
                    self._verify_non_poc_steps = 0
                    self._pending_poc_path = None
                elif wrote_untested_poc:
                    rel_poc = str(exec_data.get("relative_path") or exec_data.get("poc_path") or "")
                    self._pending_poc_path = rel_poc or None
                elif epoch_bumped:
                    self._verify_non_poc_steps = 0
                else:
                    self._verify_non_poc_steps += 1

            is_stuck_error = (
                exec_res.error is not None and exec_res.error.error_code == "STUCK_DUPLICATE_CALL"
            )
            if exec_res.status in {
                ToolRunStatus.FAILED,
                ToolRunStatus.ERROR,
                ToolRunStatus.TIMEOUT,
            }:
                err_msg = (
                    f"{exec_res.error.error_code}: {exec_res.error.message}"
                    if exec_res.error
                    else f"Tool '{step.tool_name}' ended with status={exec_res.status.value}"
                )
                if cur_phase == AuditPhase.VERIFY and (
                    is_stuck_error or self._verify_non_poc_steps >= 3
                ):
                    err_msg = f"{err_msg} {self._verify_poc_nudge(available_tools, active_hyp)}"
                if (
                    hyp_id is not None
                    and tool_spec is not None
                    and tool_spec.meta.capability in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}
                    and exec_res.error is not None
                    and exec_res.error.recoverable
                ):
                    self._poc_repair_counts[hyp_id] += 1
                    if self._poc_repair_counts[hyp_id] > budget.max_poc_repairs:
                        hyp_obj = self._store.get_hypothesis(hyp_id)
                        if hyp_obj and hyp_obj.status == HypothesisStatus.IN_PROGRESS:
                            cov = await self._coverage_gate.check(hyp_id)
                            scoped_aid = (
                                self._store.get_hypothesis_audit_id(hyp_id)
                                if hyp_obj.unverified_reason == "REVERIFY_AFTER_STALE"
                                else None
                            )
                            runs = self._store.list_tool_runs(
                                self._project_id,
                                audit_id=scoped_aid,
                                hypothesis_id=hyp_id,
                            )
                            evs = self._store.list_evidence_for_hypothesis(
                                hyp_id,
                                audit_id=scoped_aid,
                            )
                            verdict = self._verdict_engine.evaluate(
                                hyp_obj,
                                cov,
                                runs,
                                evs,
                                unrecoverable_error="MAX_POC_REPAIRS_EXCEEDED",
                            )
                            if cov.complete and verdict.status in {
                                HypothesisStatus.CONFIRMED,
                                HypothesisStatus.REJECTED,
                            }:
                                self._store.update_hypothesis_status(
                                    hyp_id,
                                    verdict.status,
                                    verification_level=verdict.verification_level,
                                    clear_unverified_reason=True,
                                )
                                self._verdicts[hyp_id] = verdict
                                self._verified_count += 1
                                self._pending_poc_path = None
                                err_msg += (
                                    f" (max PoC repairs exceeded; concluded "
                                    f"{verdict.status.value} at {verdict.verification_level})"
                                )
                            else:
                                self._store.update_hypothesis_status(
                                    hyp_id,
                                    HypothesisStatus.UNVERIFIED,
                                    verification_level=verdict.verification_level,
                                    unverified_reason="MAX_POC_REPAIRS_EXCEEDED",
                                )
                                self._verdicts[hyp_id] = verdict
                                err_msg += " (max PoC repairs exceeded; marked UNVERIFIED)"

                feedback = err_msg
                replan_required = True
                break

            if (
                tool_spec is not None
                and not tool_spec.read_only_hint
                and cur_phase in {AuditPhase.HYPOTHESIS, AuditPhase.VERIFY}
            ):
                if wrote_untested_poc:
                    rel_poc = str(exec_data.get("relative_path") or exec_data.get("poc_path") or "")
                    if exec_data.get("poc_lint_passed") is False:
                        lint_fb = str(
                            exec_data.get("lint_feedback")
                            or exec_data.get("lint_violations")
                            or "PoC lint issues detected"
                        )
                        feedback = (
                            f"PoC written to '{rel_poc}' FAILED pre-lint ({lint_fb}). "
                            "Fix the PoC violations immediately before running dynamic tests."
                        )
                    else:
                        feedback = (
                            f"PoC written to '{rel_poc}'; IMMEDIATELY execute the dynamic/fuzz "
                            "verification tool on this file next (do not re-read files or "
                            "overwrite before executing)."
                        )
                elif (
                    ran_dynamic_exec
                    and exec_data.get("passed") is False
                    and exec_data.get("failure_summary")
                ):
                    feedback = (
                        f"Dynamic verification '{step.tool_name}' ran but test failed: "
                        f"{exec_data['failure_summary']}. Repair the PoC or inspect the guard."
                    )
                else:
                    feedback = (
                        f"Side-effect step '{step.tool_name}' completed; "
                        "re-plan next verification step."
                    )
                if cur_phase == AuditPhase.VERIFY and self._verify_non_poc_steps >= 3:
                    feedback = f"{feedback} {self._verify_poc_nudge(available_tools, active_hyp)}"
                replan_required = True
                break

            if exec_res.output is not None and exec_res.output.metadata.get("stuck_detected"):
                feedback = (
                    f"Duplicate call detected for '{step.tool_name}'; choose a different action."
                )
                if cur_phase == AuditPhase.VERIFY:
                    feedback = f"{feedback} {self._verify_poc_nudge(available_tools, active_hyp)}"
                replan_required = True
                break

            if cur_phase == AuditPhase.VERIFY and self._verify_non_poc_steps >= 3:
                feedback = self._verify_poc_nudge(available_tools, active_hyp)
                replan_required = True
                break

        if (
            cur_phase == AuditPhase.HYPOTHESIS
            and not planner_out.hypothesis_proposals
            and self._state.phase_steps.get(AuditPhase.HYPOTHESIS, 0) >= 3
            and not self._store.list_hypotheses(self._project_id)
        ):
            hypo_nudge = (
                "HYPOTHESIS action required: stop re-reading files and call `propose_hypotheses` "
                "now with concrete vulnerability hypotheses grounded in observed code/findings "
                "(then call `request_phase_transition` to enter VERIFY)."
            )
            feedback = f"{feedback} {hypo_nudge}" if feedback else hypo_nudge

        # ---------------- CoverageGate & VerdictEngine in VERIFY ----------------
        concluded_hypotheses: list[str] = []
        if cur_phase == AuditPhase.VERIFY and active_hyp is not None:
            refreshed = self._store.get_hypothesis(active_hyp.hypothesis_id)
            if refreshed is not None and refreshed.status == HypothesisStatus.IN_PROGRESS:
                cov = await self._coverage_gate.check(refreshed.hypothesis_id)
                if cov.complete:
                    scoped_aid = (
                        self._store.get_hypothesis_audit_id(refreshed.hypothesis_id)
                        if refreshed.unverified_reason == "REVERIFY_AFTER_STALE"
                        else None
                    )
                    runs = self._store.list_tool_runs(
                        self._project_id,
                        audit_id=scoped_aid,
                        hypothesis_id=refreshed.hypothesis_id,
                    )
                    evs = self._store.list_evidence_for_hypothesis(
                        refreshed.hypothesis_id,
                        audit_id=scoped_aid,
                    )
                    verdict = self._verdict_engine.evaluate(refreshed, cov, runs, evs)
                    self._store.update_hypothesis_status(
                        refreshed.hypothesis_id,
                        verdict.status,
                        verification_level=verdict.verification_level,
                        unverified_reason=(
                            None
                            if verdict.status != HypothesisStatus.UNVERIFIED
                            else verdict.reason
                        ),
                        clear_unverified_reason=(verdict.status != HypothesisStatus.UNVERIFIED),
                    )
                    self._verdicts[refreshed.hypothesis_id] = verdict
                    self._verified_count += 1
                    self._pending_poc_path = None
                    concluded_hypotheses.append(refreshed.hypothesis_id)
                    feedback = (
                        f"Hypothesis {refreshed.hypothesis_id} concluded as "
                        f"{verdict.status.value} ({verdict.verification_level})"
                    )
                elif not feedback:
                    feedback = (
                        f"Hypothesis {refreshed.hypothesis_id} still missing verification tools: "
                        f"{', '.join(cov.missing_tools)}"
                    )

        # ---------------- Code-Owned Phase Transition Gate ----------------
        transitioned_to: AuditPhase | None = None
        if not denied:
            transitioned_to, gate_feedback = await self._evaluate_phase_transition(
                audit_id=audit_id,
                cur_phase=cur_phase,
                transition_hint=planner_out.transition_hint,
                budget=budget,
                replan_required=replan_required,
                proposed_count=len(planner_out.hypothesis_proposals),
                steps_executed=steps_executed,
            )
            if gate_feedback:
                feedback = gate_feedback
            if transitioned_to is not None:
                self._state.current_phase = transitioned_to
                self._verify_non_poc_steps = 0
                self._pending_poc_path = None
                self._context_manager.compact_history_on_phase_transition(
                    audit_id,
                    previous_phase=cur_phase,
                    new_phase=transitioned_to,
                )

        return TurnOutcome(
            phase=cur_phase,
            steps_executed=steps_executed,
            denied=denied,
            replan_required=replan_required,
            phase_transitioned_to=transitioned_to,
            concluded_hypotheses=concluded_hypotheses,
            feedback=feedback,
        )

    @staticmethod
    def _verify_poc_nudge(
        available_tools: list[ToolSpec],
        active_hyp: VulnerabilityHypothesis | None,
    ) -> str:
        formatted_tools: list[str] = []
        for spec in available_tools:
            if spec.read_only_hint:
                continue
            if spec.meta.capability not in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}:
                continue
            req_fields = spec.input_schema.get("required", [])
            if isinstance(req_fields, list) and req_fields:
                formatted_tools.append(
                    f"{spec.full_name}(required: {', '.join(str(r) for r in req_fields)})"
                )
            else:
                formatted_tools.append(spec.full_name)

        tools_hint = (
            f" Available PoC/test action tools: {'; '.join(formatted_tools)}."
            if formatted_tools
            else ""
        )
        hyp_hint = (
            f" for active hypothesis {active_hyp.hypothesis_id} ({active_hyp.target_location.file})"
            if active_hyp is not None
            else ""
        )
        return (
            "VERIFY action required: stop reading/searching and immediately create a minimal "
            f"PoC test file{hyp_hint}, then execute dynamic/fuzz verification (prefer passing "
            "`test_contract_code` + `hypothesis_id` directly to the dynamic test runner in one "
            f"step when supported).{tools_hint}"
        )

    async def _evaluate_phase_transition(
        self,
        *,
        audit_id: str,
        cur_phase: AuditPhase,
        transition_hint: bool,
        budget: BudgetConfig,
        replan_required: bool,
        proposed_count: int = 0,
        steps_executed: int = 0,
    ) -> tuple[AuditPhase | None, str | None]:
        if cur_phase == AuditPhase.SCOPING:
            if transition_hint and not replan_required:
                return (AuditPhase.RECON, "Transitioned SCOPING -> RECON")
            return (None, None)

        if cur_phase == AuditPhase.RECON:
            recon_done, missing = await self._coverage_gate.check_recon_phase_complete(audit_id)
            if transition_hint and not recon_done:
                return (
                    None,
                    f"RECON cannot exit yet; remaining required tools: {', '.join(missing)}",
                )
            if (transition_hint or recon_done) and recon_done and not replan_required:
                return (AuditPhase.HYPOTHESIS, "Transitioned RECON -> HYPOTHESIS")
            return (None, None)

        if cur_phase == AuditPhase.HYPOTHESIS:
            should_advance = transition_hint or (proposed_count > 0 and steps_executed == 0)
            if should_advance and not replan_required:
                pending = self._store.get_hypotheses_requiring_verification(self._project_id)
                if pending:
                    return (AuditPhase.VERIFY, "Transitioned HYPOTHESIS -> VERIFY")
                return (AuditPhase.REPORT, "No OPEN/STALE hypotheses; transitioned to REPORT")
            return (None, None)

        if cur_phase == AuditPhase.VERIFY:
            remaining = self._store.list_hypotheses(
                self._project_id,
                statuses={
                    HypothesisStatus.OPEN,
                    HypothesisStatus.IN_PROGRESS,
                    HypothesisStatus.STALE,
                },
            )
            if not remaining:
                return (
                    AuditPhase.REPORT,
                    "All hypotheses concluded; transitioned VERIFY -> REPORT",
                )
            if self._verified_count >= budget.max_hypotheses_verified:
                self._mark_remaining_unverified("BUDGET_EXCEEDED: max_hypotheses_verified")
                return (
                    AuditPhase.REPORT,
                    "Reached max_hypotheses_verified; transitioned VERIFY -> REPORT",
                )
            if transition_hint:
                rem_ids = ", ".join(h.hypothesis_id for h in remaining)
                return (
                    None,
                    f"VERIFY cannot exit while hypotheses remain open/in-progress: {rem_ids}",
                )
            return (None, None)

        return (None, None)

    def finalize_report(
        self,
        audit_id: str,
        *,
        status: SessionStatus = SessionStatus.COMPLETED,
        termination_reason: str = "Completed all 5 audit phases",
    ) -> AuditSessionOutput:
        """Promote concluded hypotheses to AuditFindings and return AuditSessionOutput."""
        self._state.current_phase = AuditPhase.REPORT
        self._state.loop_stage = LoopStage.TERMINATED

        existing_findings = {
            f.hypothesis_id: f for f in self._store.list_findings(self._project_id)
        }
        all_hyps = self._store.list_hypotheses(self._project_id)

        for hyp in all_hyps:
            existing = existing_findings.get(hyp.hypothesis_id)
            if existing is not None and hyp.hypothesis_id not in self._verdicts:
                continue
            if hyp.status not in {HypothesisStatus.CONFIRMED, HypothesisStatus.UNVERIFIED}:
                continue
            verdict = self._verdicts.get(hyp.hypothesis_id)
            if verdict is None or verdict.verification_level is None:
                continue
            if not verdict.supporting_evidence_ids:
                continue

            impact, likelihood = assess_impact_likelihood(
                hyp.vulnerability_type,
                confirmed=(hyp.status == HypothesisStatus.CONFIRMED),
                verification_level=(
                    verdict.verification_level.value if verdict.verification_level else None
                ),
            )
            finding = self._verdict_engine.build_audit_finding(
                hyp,
                verdict,
                title=f"{hyp.vulnerability_type.value} in {hyp.target_location.file}",
                impact=impact,
                likelihood=likelihood,
                description=hyp.trigger_condition,
                recommendation=recommendation_for(
                    hyp.vulnerability_type,
                    file=hyp.target_location.file,
                    function=hyp.target_location.function,
                ),
            )
            if existing is not None:
                finding = finding.model_copy(update={"finding_id": existing.finding_id})
            self._store.save_finding(self._project_id, audit_id, finding)

        findings: list[AuditFinding] = self._store.list_findings(self._project_id)
        all_evidence: list[Evidence] = []
        seen_ev_ids: set[str] = set()
        for hyp in all_hyps:
            for ev in self._store.list_evidence_for_hypothesis(hyp.hypothesis_id):
                if ev.evidence_id not in seen_ev_ids:
                    seen_ev_ids.add(ev.evidence_id)
                    all_evidence.append(ev)

        unverified_summary = [
            {
                "hypothesis_id": h.hypothesis_id,
                "reason": h.unverified_reason or "UNVERIFIED",
                "file": h.target_location.file,
            }
            for h in all_hyps
            if h.status == HypothesisStatus.UNVERIFIED
        ]

        return AuditSessionOutput(
            audit_id=audit_id,
            status=status,
            termination_reason=termination_reason,
            findings=findings,
            evidence_records=all_evidence,
            execution_summary={
                "executed_steps": self._state.executed_steps,
                "phase_steps": {k.value: v for k, v in self._state.phase_steps.items()},
                "workspace_epoch": self._state.workspace_epoch,
                "total_tokens": self._total_tokens,
                "total_cost_usd": self._total_cost_usd,
                "verified_count": self._verified_count,
                "unverified_hypotheses": unverified_summary,
            },
        )
