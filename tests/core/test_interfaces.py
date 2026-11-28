"""Unit tests verifying acyclic Protocol interfaces in veriagent/core/interfaces.py (ADR D10)."""

from pathlib import Path
from typing import Any

from veriagent.core.interfaces import (
    IApprovalPolicy,
    ICoverageGate,
    IMcpHub,
    IPlanning,
    IToolCatalog,
)
from veriagent.core.mcp_hub import McpClientHub
from veriagent.schemas import (
    ApprovalDecision,
    ApprovalStatus,
    AuditPhase,
    AuditPlan,
    CoverageReport,
    PlannerOutput,
    PlanningRequest,
    PlanStep,
    ToolSpec,
)


class _StubApproval:
    async def approve(self, step: PlanStep, tool_spec: ToolSpec) -> ApprovalDecision:
        return ApprovalDecision(status=ApprovalStatus.APPROVED)


class _StubPlanner:
    async def create_plan(self, request: PlanningRequest) -> PlannerOutput:
        return PlannerOutput(
            plan=AuditPlan(
                audit_id=request.audit_id,
                phase=request.phase,
                objective=request.objective,
                steps=[],
            )
        )


class _StubCoverageGate:
    async def check(self, hypothesis_id: str) -> CoverageReport:
        return CoverageReport(hypothesis_id=hypothesis_id, complete=True)


def test_protocols_runtime_checkable(tmp_path: Path) -> None:
    hub = McpClientHub({}, workspace_root=tmp_path)
    assert isinstance(hub, IToolCatalog)
    assert isinstance(hub, IMcpHub)
    assert isinstance(_StubApproval(), IApprovalPolicy)
    assert isinstance(_StubPlanner(), IPlanning)
    assert isinstance(_StubCoverageGate(), ICoverageGate)


async def test_stub_planner_returns_planner_output() -> None:
    planner: IPlanning = _StubPlanner()
    out: Any = await planner.create_plan(
        PlanningRequest(audit_id="AUD-1", phase=AuditPhase.RECON, objective="Recon")
    )
    assert isinstance(out, PlannerOutput)
