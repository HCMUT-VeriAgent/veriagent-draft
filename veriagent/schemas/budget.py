"""Audit session configuration, budgets, and loop state schemas (ADR D7, D9, D11)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from veriagent.schemas.entities import AuditFinding, Evidence
from veriagent.schemas.ids import new_audit_id


class AuditPhase(StrEnum):
    SCOPING = "SCOPING"
    RECON = "RECON"
    HYPOTHESIS = "HYPOTHESIS"
    VERIFY = "VERIFY"
    REPORT = "REPORT"


class OperationMode(StrEnum):
    REPL = "REPL"
    AUTONOMOUS = "AUTONOMOUS"


class LoopStage(StrEnum):
    PLANNING = "PLANNING"
    ACTING = "ACTING"
    OBSERVING = "OBSERVING"
    REFLECTING = "REFLECTING"
    TERMINATED = "TERMINATED"


class SessionStatus(StrEnum):
    COMPLETED = "COMPLETED"
    PARTIAL_STOPPED = "PARTIAL_STOPPED"
    FAILED = "FAILED"


class BudgetConfig(BaseModel):
    max_steps: int = Field(default=80, ge=1)
    max_steps_per_phase: dict[AuditPhase, int] = Field(
        default_factory=lambda: {
            AuditPhase.SCOPING: 10,
            AuditPhase.RECON: 15,
            AuditPhase.HYPOTHESIS: 15,
            AuditPhase.VERIFY: 40,
            AuditPhase.REPORT: 5,
        }
    )
    max_duration_s: int = Field(default=900, ge=1)
    max_tokens: int = Field(default=200_000, ge=1000)
    max_cost_usd: float = Field(default=5.0, gt=0.0)
    max_plan_retries: int = Field(default=3, ge=0)
    max_poc_repairs: int = Field(default=3, ge=0)
    max_hypotheses_verified: int = Field(default=20, ge=1)


class OnchainTarget(BaseModel):
    chain_id: int = Field(..., ge=1)
    address: str = Field(..., pattern=r"^0x[a-fA-F0-9]{40}$")
    rpc_url: str = Field(..., min_length=1)
    fork_block: int | None = Field(default=None, ge=0)


class AuditTaskRequest(BaseModel):
    audit_id: str = Field(default_factory=new_audit_id)
    audit_target: str = Field(..., min_length=1)
    scope: list[str] = Field(default_factory=list)
    objective: str = "Comprehensive smart contract security audit"
    operation_mode: OperationMode = OperationMode.AUTONOMOUS
    budget_config: BudgetConfig = Field(default_factory=BudgetConfig)
    onchain_target: OnchainTarget | None = None


class LoopState(BaseModel):
    current_phase: AuditPhase = AuditPhase.SCOPING
    loop_stage: LoopStage = LoopStage.PLANNING
    active_plan_id: str | None = None
    current_step_id: str | None = None
    executed_steps: int = Field(default=0, ge=0)
    phase_steps: dict[AuditPhase, int] = Field(default_factory=dict)
    workspace_epoch: int = Field(default=0, ge=0)


class AuditSessionOutput(BaseModel):
    audit_id: str
    status: SessionStatus
    termination_reason: str
    findings: list[AuditFinding] = Field(default_factory=list)
    evidence_records: list[Evidence] = Field(default_factory=list)
    execution_summary: dict[str, Any] = Field(default_factory=dict)
