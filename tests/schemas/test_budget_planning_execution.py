"""Unit tests for BudgetConfig, AuditPlan constraints, PlannerOutput, and Execution schemas."""

import pytest
from pydantic import ValidationError
from veriagent.schemas import (
    AuditPhase,
    AuditPlan,
    AuditTaskRequest,
    BudgetConfig,
    ExecutionError,
    ExecutionErrorType,
    ExecutionResult,
    OnchainTarget,
    PlannerOutput,
    PlanStep,
    ToolRunStatus,
)


def test_budget_config_defaults_and_validation() -> None:
    cfg = BudgetConfig()
    assert cfg.max_tokens == 800_000
    assert cfg.max_steps_per_phase[AuditPhase.RECON] == 6
    assert cfg.max_poc_repairs == 3
    assert cfg.max_hypotheses_verified >= 1

    with pytest.raises(ValidationError):
        BudgetConfig(max_steps=0)

    req = AuditTaskRequest(
        audit_target="./contracts",
        onchain_target=OnchainTarget(
            chain_id=1,
            address="0x1111111111111111111111111111111111111111",
            rpc_url="http://127.0.0.1:8545",
        ),
    )
    assert req.audit_id.startswith("AUD-")


def test_audit_plan_enforces_max_3_steps_and_acyclic_dependencies() -> None:
    steps = [
        PlanStep(step_id=f"s{i}", description=f"step {i}", tool_name="slither.query_findings")
        for i in range(4)
    ]
    with pytest.raises(ValidationError, match="<= 3 steps"):
        AuditPlan(
            audit_id="AUD-1",
            phase=AuditPhase.VERIFY,
            objective="Verify HYP-1",
            steps=steps,
        )

    # Cycle detection
    cyclic = [
        PlanStep(step_id="a", description="A", tool_name="foundry.run_test", depends_on=["b"]),
        PlanStep(step_id="b", description="B", tool_name="foundry.run_test", depends_on=["a"]),
    ]
    with pytest.raises(ValidationError, match="Dependency cycle"):
        AuditPlan(
            audit_id="AUD-1",
            phase=AuditPhase.VERIFY,
            objective="Cyclic",
            steps=cyclic,
        )


def test_planner_output_forbids_finding_updates() -> None:
    plan = AuditPlan(
        audit_id="AUD-1",
        phase=AuditPhase.HYPOTHESIS,
        objective="Inspect withdraw",
        steps=[],
    )
    with pytest.raises(ValidationError):
        PlannerOutput.model_validate(
            {
                "reasoning_thought": "Trying to self-confirm",
                "plan": plan.model_dump(),
                "finding_updates": [{"status": "CONFIRMED"}],
            }
        )


def test_execution_result_business_vs_transport_error() -> None:
    err = ExecutionError(
        error_code="COMPILER_ERROR",
        error_type=ExecutionErrorType.BUSINESS,
        message="DeclarationError",
        recoverable=True,
        is_business_error=True,
    )
    res = ExecutionResult(
        execution_id="EXE-1",
        step_id="STP-1",
        tool_name="foundry.run_test",
        status=ToolRunStatus.FAILED,
        error=err,
    )
    dumped = ExecutionResult.model_validate_json(res.model_dump_json())
    assert dumped.error is not None
    assert dumped.error.is_business_error is True
    assert dumped.error.recoverable is True
