"""Dynamic Verification Matrix and Coverage Gate (ADR D2, D4, D10).

Derives all verification requirements solely from `IToolCatalog` (`tools/list` metadata).
Contains zero hard-coded tool or server names.
"""

from __future__ import annotations

from veriagent.core.interfaces import IToolCatalog
from veriagent.core.verdict_engine import is_valid_l3_poc_evidence
from veriagent.memory.project_store import ProjectStore
from veriagent.schemas import (
    AuditPhase,
    CoverageItem,
    CoverageReport,
    EvidenceType,
    HypothesisStatus,
    ToolCapability,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
)

DEFAULT_VERIFY_CAPABILITIES: frozenset[ToolCapability] = frozenset(
    {
        ToolCapability.STRUCTURE,
        ToolCapability.STATIC,
        ToolCapability.DYNAMIC,
        ToolCapability.FUZZ,
        ToolCapability.ONCHAIN,
    }
)


class CoverageGate:
    """Enforces full-tool verification coverage and stage ordering before conclusion."""

    def __init__(
        self,
        catalog: IToolCatalog,
        store: ProjectStore,
        project_id: str,
        *,
        max_retries_for_failed: int = 3,
        verify_capabilities: frozenset[ToolCapability] | None = None,
    ) -> None:
        self._catalog = catalog
        self._store = store
        self._project_id = project_id
        self._max_retries_for_failed = max_retries_for_failed
        self._verify_capabilities = (
            verify_capabilities if verify_capabilities is not None else DEFAULT_VERIFY_CAPABILITIES
        )

    async def build_verification_matrix(self) -> list[ToolSpec]:
        """Build ordered Verification Matrix dynamically from `IToolCatalog` metadata."""
        tools = await self._catalog.list_tools(phase=AuditPhase.VERIFY)
        matrix = [t for t in tools if t.meta.capability in self._verify_capabilities]
        matrix.sort(key=lambda t: (t.meta.stage, t.full_name))
        return matrix

    async def check(self, hypothesis_id: str) -> CoverageReport:
        """Evaluate whether every required verification tool has a valid ToolRun."""
        hypothesis = self._store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError(f"Unknown hypothesis_id: '{hypothesis_id}'")

        matrix = await self.build_verification_matrix()

        if hypothesis.status == HypothesisStatus.STALE:
            stale_items = [
                CoverageItem(
                    tool_name=spec.full_name,
                    capability=spec.meta.capability.value,
                    stage=spec.meta.stage,
                    satisfied=False,
                    reason="Hypothesis is STALE after source file change; re-verification required",
                )
                for spec in matrix
            ]
            return CoverageReport(
                hypothesis_id=hypothesis_id,
                complete=False,
                items=stale_items,
                missing_tools=[spec.full_name for spec in matrix],
            )

        scoped_audit_id: str | None = None
        if hypothesis.unverified_reason == "REVERIFY_AFTER_STALE":
            scoped_audit_id = self._store.get_hypothesis_audit_id(hypothesis_id)

        runs = self._store.list_tool_runs(
            self._project_id,
            audit_id=scoped_audit_id,
            hypothesis_id=hypothesis_id,
        )
        project_runs = self._store.list_tool_runs(
            self._project_id,
            audit_id=scoped_audit_id,
        )
        has_recon_static_ok = any(
            r.hypothesis_id is None and r.status == ToolRunStatus.OK for r in project_runs
        )
        completed_project_tools = {
            r.full_tool_name
            for r in project_runs
            if r.hypothesis_id is None and r.status == ToolRunStatus.OK
        }
        hyp_evidence = self._store.list_evidence_for_hypothesis(
            hypothesis_id,
            audit_id=scoped_audit_id,
        )
        has_verified_l3_poc = any(is_valid_l3_poc_evidence(ev) for ev in hyp_evidence)
        has_verified_guard_proof = any(
            ev.evidence_type == EvidenceType.POC_TEST
            and ev.content.get("poc_lint_passed") is True
            and ev.content.get("passed") is True
            and (
                ev.content.get("guard_proved") is True or bool(ev.content.get("reverted_at_guard"))
            )
            for ev in hyp_evidence
        )

        items: list[CoverageItem] = []
        missing_tools: list[str] = []

        for spec in matrix:
            matching_runs = [r for r in runs if r.full_tool_name == spec.full_name]
            if (has_verified_l3_poc or has_verified_guard_proof) and spec.meta.capability in {
                ToolCapability.STRUCTURE,
                ToolCapability.STATIC,
                ToolCapability.DYNAMIC,
                ToolCapability.FUZZ,
            }:
                item = CoverageItem(
                    tool_name=spec.full_name,
                    capability=spec.meta.capability.value,
                    stage=spec.meta.stage,
                    satisfied=True,
                    status=ToolRunStatus.OK,
                    reason=(
                        "Reproduced at L3 via verified PoC"
                        if has_verified_l3_poc
                        else "Valid guard proved via dynamic verification test"
                    ),
                )
            elif (
                not matching_runs
                and spec.meta.capability == ToolCapability.STATIC
                and has_recon_static_ok
            ):
                item = CoverageItem(
                    tool_name=spec.full_name,
                    capability=spec.meta.capability.value,
                    stage=spec.meta.stage,
                    satisfied=True,
                    status=ToolRunStatus.OK,
                    reason="Static analysis already completed in RECON",
                )
            elif (
                not matching_runs
                and spec.meta.capability == ToolCapability.STRUCTURE
                and spec.full_name in completed_project_tools
            ):
                item = CoverageItem(
                    tool_name=spec.full_name,
                    capability=spec.meta.capability.value,
                    stage=spec.meta.stage,
                    satisfied=True,
                    status=ToolRunStatus.OK,
                    reason="Structural analysis already completed in SCOPING/RECON",
                )
            else:
                item = self._evaluate_tool_runs(spec, hypothesis.target_location, matching_runs)
            items.append(item)
            if not item.satisfied:
                missing_tools.append(spec.full_name)

        return CoverageReport(
            hypothesis_id=hypothesis_id,
            complete=len(missing_tools) == 0,
            items=items,
            missing_tools=missing_tools,
        )

    def _evaluate_tool_runs(
        self,
        spec: ToolSpec,
        target_location: object,
        runs: list[ToolRun],
    ) -> CoverageItem:
        if not runs:
            return CoverageItem(
                tool_name=spec.full_name,
                capability=spec.meta.capability.value,
                stage=spec.meta.stage,
                satisfied=False,
                reason="No ToolRun recorded for hypothesis",
            )

        # 1. Check for server-returned NOT_APPLICABLE (project-wide or intersecting target)
        for run in reversed(runs):
            if run.status == ToolRunStatus.NOT_APPLICABLE and (
                run.target_location is None or run.target_location.intersects(target_location)  # type: ignore[arg-type]
            ):
                return CoverageItem(
                    tool_name=spec.full_name,
                    capability=spec.meta.capability.value,
                    stage=spec.meta.stage,
                    satisfied=True,
                    run_id=run.run_id,
                    status=run.status,
                    reason=run.not_applicable_reason or "Server reported not_applicable",
                )

        # 2. Check for OK run strictly intersecting hypothesis.target_location
        #    (or a hypothesis-bound `.t.sol` PoC test file for DYNAMIC/FUZZ tools)
        saw_irrelevant_ok = False
        is_poc_tool = (
            spec.meta.capability in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}
            and not spec.read_only_hint
        )
        for run in reversed(runs):
            if run.status == ToolRunStatus.OK:
                if (
                    run.target_location is not None
                    and (
                        run.target_location.intersects(target_location)  # type: ignore[arg-type]
                        or (
                            is_poc_tool
                            and run.target_location.file.replace("\\", "/")
                            .lower()
                            .endswith(".t.sol")
                        )
                    )
                ) or (
                    is_poc_tool and run.hypothesis_id is not None and run.target_location is None
                ):
                    return CoverageItem(
                        tool_name=spec.full_name,
                        capability=spec.meta.capability.value,
                        stage=spec.meta.stage,
                        satisfied=True,
                        run_id=run.run_id,
                        status=run.status,
                        reason="Verified with intersecting target_location or hypothesis PoC test",
                    )
                saw_irrelevant_ok = True

        # 3. Check FAILED / ERROR / TIMEOUT runs after exhausting retries
        relevant_failures = [
            r
            for r in runs
            if r.status in {ToolRunStatus.FAILED, ToolRunStatus.ERROR, ToolRunStatus.TIMEOUT}
            and (
                r.target_location is None or r.target_location.intersects(target_location)  # type: ignore[arg-type]
            )
        ]
        if len(relevant_failures) >= self._max_retries_for_failed:
            last_fail = relevant_failures[-1]
            return CoverageItem(
                tool_name=spec.full_name,
                capability=spec.meta.capability.value,
                stage=spec.meta.stage,
                satisfied=True,
                run_id=last_fail.run_id,
                status=last_fail.status,
                reason=(
                    f"Retries exhausted ({len(relevant_failures)}/{self._max_retries_for_failed})"
                ),
            )

        if saw_irrelevant_ok and not relevant_failures:
            last_run = runs[-1]
            return CoverageItem(
                tool_name=spec.full_name,
                capability=spec.meta.capability.value,
                stage=spec.meta.stage,
                satisfied=False,
                run_id=last_run.run_id,
                status=last_run.status,
                reason="Irrelevant or missing target_location",
            )

        last_run = runs[-1]
        remaining = self._max_retries_for_failed - len(relevant_failures)
        return CoverageItem(
            tool_name=spec.full_name,
            capability=spec.meta.capability.value,
            stage=spec.meta.stage,
            satisfied=False,
            run_id=last_run.run_id,
            status=last_run.status,
            reason=(
                f"Tool failed ({len(relevant_failures)}/{self._max_retries_for_failed} attempts; "
                f"{remaining} retries remaining)"
            ),
        )

    async def check_stage_allowed(
        self,
        hypothesis_id: str,
        tool_spec: ToolSpec,
    ) -> tuple[bool, str]:
        """Enforce verification stage ordering (stage 1 -> 2 -> 3 -> 4) in code (ADR D2)."""
        if AuditPhase.VERIFY not in tool_spec.meta.phases:
            return (True, "")

        if (
            tool_spec.meta.capability in {ToolCapability.DYNAMIC, ToolCapability.FUZZ}
            and not tool_spec.read_only_hint
        ):
            recon_static_tools = {
                t.full_name
                for t in await self._catalog.list_tools(phase=AuditPhase.RECON)
                if t.meta.capability == ToolCapability.STATIC
            }
            project_runs = self._store.list_tool_runs(self._project_id)
            has_project_static_ok = any(
                r.hypothesis_id is None
                and r.status == ToolRunStatus.OK
                and r.full_tool_name in recon_static_tools
                for r in project_runs
            )
            if has_project_static_ok:
                return (True, "")

        report = await self.check(hypothesis_id)
        blocking = [
            item
            for item in report.items
            if not item.satisfied and item.stage < tool_spec.meta.stage
        ]
        if blocking:
            min_stage = min(item.stage for item in blocking)
            missing = ", ".join(item.tool_name for item in blocking if item.stage == min_stage)
            return (
                False,
                f"Stage {tool_spec.meta.stage} blocked for {hypothesis_id}: "
                f"complete stage {min_stage} tools first ({missing})",
            )
        return (True, "")

    async def check_recon_phase_complete(self, audit_id: str) -> tuple[bool, list[str]]:
        """Verify all tools advertising phase=RECON have completed project-level runs (ADR D4)."""
        recon_tools = await self._catalog.list_tools(phase=AuditPhase.RECON)
        runs = self._store.list_tool_runs(self._project_id, audit_id=audit_id)

        completed_names = {
            r.full_tool_name
            for r in runs
            if r.status in {ToolRunStatus.OK, ToolRunStatus.NOT_APPLICABLE}
        }
        missing = sorted(
            spec.full_name for spec in recon_tools if spec.full_name not in completed_names
        )
        return (len(missing) == 0, missing)
