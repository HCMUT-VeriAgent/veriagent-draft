"""Execution, approval, coverage gate, and context I/O schemas (ADR D2, D7, D10, D12)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from veriagent.schemas.budget import AuditPhase
from veriagent.schemas.entities import (
    AuditFinding,
    ContractContext,
    Evidence,
    ToolRun,
    ToolRunStatus,
    VulnerabilityHypothesis,
)
from veriagent.schemas.ids import new_execution_id


class ApprovalStatus(StrEnum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"


class ApprovalDecision(BaseModel):
    status: ApprovalStatus
    feedback: str | None = None


class ExecutionRequest(BaseModel):
    execution_id: str = Field(default_factory=new_execution_id)
    audit_id: str
    step_id: str
    tool_name: str = Field(..., min_length=1)
    parameters: dict[str, Any] = Field(default_factory=dict)
    hypothesis_id: str | None = None
    workspace_root: str | None = None


class ExecutionErrorType(StrEnum):
    VALIDATION = "VALIDATION"
    RESOLUTION = "RESOLUTION"
    BUSINESS = "BUSINESS"
    TRANSPORT = "TRANSPORT"
    TIMEOUT = "TIMEOUT"


class ExecutionError(BaseModel):
    error_code: str
    error_type: ExecutionErrorType
    message: str
    recoverable: bool = False
    is_business_error: bool = False


class ToolOutput(BaseModel):
    data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    resource_uri: str | None = None
    sha256: str | None = None


class ExecutionResult(BaseModel):
    execution_id: str
    step_id: str
    tool_name: str
    status: ToolRunStatus
    tool_run: ToolRun | None = None
    output: ToolOutput | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    error: ExecutionError | None = None
    duration_ms: int = Field(default=0, ge=0)


class CoverageItem(BaseModel):
    tool_name: str
    capability: str
    stage: int
    satisfied: bool
    run_id: str | None = None
    status: ToolRunStatus | None = None
    reason: str = ""


class CoverageReport(BaseModel):
    hypothesis_id: str
    complete: bool
    items: list[CoverageItem] = Field(default_factory=list)
    missing_tools: list[str] = Field(default_factory=list)


class ContextRequest(BaseModel):
    audit_id: str
    current_phase: AuditPhase
    focus_targets: list[str] = Field(default_factory=list)
    include_history: bool = True
    max_items: int = Field(default=20, ge=1)


class AuditContext(BaseModel):
    audit_id: str
    current_phase: AuditPhase
    contract_context: ContractContext | None = None
    execution_history: list[dict[str, Any]] = Field(default_factory=list)
    active_hypotheses: list[VulnerabilityHypothesis] = Field(default_factory=list)
    evidence_summary: list[dict[str, Any]] = Field(default_factory=list)
    prior_findings_summary: list[dict[str, Any]] = Field(default_factory=list)
    confirmed_findings: list[AuditFinding] = Field(default_factory=list)
    estimated_tokens: int = Field(default=0, ge=0)


class ContextUpdateRequest(BaseModel):
    audit_id: str
    step_id: str
    execution_result: ExecutionResult
    new_hypotheses: list[VulnerabilityHypothesis] = Field(default_factory=list)


class ContextUpdateResult(BaseModel):
    audit_id: str
    updated_step_id: str
    success: bool
    error_message: str | None = None
