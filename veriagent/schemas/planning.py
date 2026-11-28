"""Dynamic MCP tool metadata and planning schemas (ADR D2, D4, D5, D10)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from veriagent.schemas.budget import AuditPhase
from veriagent.schemas.entities import CodeLocation
from veriagent.schemas.ids import new_plan_id, new_step_id
from veriagent.schemas.taxonomy import VulnerabilityType


class ToolCapability(StrEnum):
    STRUCTURE = "structure"
    STATIC = "static"
    DYNAMIC = "dynamic"
    FUZZ = "fuzz"
    ONCHAIN = "onchain"


class ToolMeta(BaseModel):
    """Parsed from MCP tool `_meta.veriagent` (ADR D2)."""

    phases: list[AuditPhase] = Field(..., min_length=1)
    capability: ToolCapability
    stage: int = Field(..., ge=1, le=4)
    timeout_s: float = Field(default=120.0, gt=0.0)


class ToolSpec(BaseModel):
    """Dynamic tool descriptor populated strictly from MCP `tools/list`."""

    server: str
    name: str
    full_name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    read_only_hint: bool = False
    destructive_hint: bool = False
    meta: ToolMeta
    server_version: str = "unknown"

    @model_validator(mode="after")
    def _validate_namespace(self) -> ToolSpec:
        expected = f"{self.server}.{self.name}"
        if self.full_name != expected:
            raise ValueError(f"full_name must be '{expected}', got '{self.full_name}'")
        return self


class PlanStatus(StrEnum):
    READY = "READY"
    INVALID = "INVALID"


class PlanStep(BaseModel):
    step_id: str = Field(default_factory=new_step_id)
    description: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    parameters: dict[str, Any] = Field(default_factory=dict)
    hypothesis_id: str | None = None
    expected_output: str = ""
    depends_on: list[str] = Field(default_factory=list)


class AuditPlan(BaseModel):
    plan_id: str = Field(default_factory=new_plan_id)
    audit_id: str
    phase: AuditPhase
    objective: str = Field(..., min_length=1)
    steps: list[PlanStep] = Field(default_factory=list)
    status: PlanStatus = PlanStatus.READY

    @model_validator(mode="after")
    def _validate_plan_constraints(self) -> AuditPlan:
        if self.phase in {AuditPhase.HYPOTHESIS, AuditPhase.VERIFY} and len(self.steps) > 3:
            raise ValueError(f"AuditPlan in {self.phase.value} must have <= 3 steps (ADR D4)")

        step_ids = {step.step_id for step in self.steps}
        if len(step_ids) != len(self.steps):
            raise ValueError("Duplicate step_id in AuditPlan")

        deps: dict[str, list[str]] = {}
        for step in self.steps:
            for dep in step.depends_on:
                if dep not in step_ids:
                    raise ValueError(f"Unknown dependency '{dep}' in step '{step.step_id}'")
            deps[step.step_id] = list(step.depends_on)

        # Cycle detection via DFS coloring: 0=unvisited, 1=visiting, 2=visited
        color: dict[str, int] = {sid: 0 for sid in step_ids}

        def dfs(node: str) -> None:
            color[node] = 1
            for nxt in deps[node]:
                if color[nxt] == 1:
                    raise ValueError(f"Dependency cycle detected involving '{nxt}'")
                if color[nxt] == 0:
                    dfs(nxt)
            color[node] = 2

        for sid in step_ids:
            if color[sid] == 0:
                dfs(sid)

        return self


class HypothesisProposal(BaseModel):
    """LLM proposal for a new hypothesis; system assigns hypothesis_id."""

    vulnerability_type: VulnerabilityType
    target_location: CodeLocation
    trigger_condition: str = Field(..., min_length=1)
    rationale: str = ""


class PlanningRequest(BaseModel):
    audit_id: str
    phase: AuditPhase
    scope: list[str] = Field(default_factory=list)
    objective: str
    context: dict[str, Any] = Field(default_factory=dict)
    available_tools: list[ToolSpec] = Field(default_factory=list)
    execution_feedback: str | None = None
    user_instruction: str | None = None


class PlannerOutput(BaseModel):
    """Structured output returned by IPlanning (ADR D3, D10).

    `extra="forbid"` ensures LLMs can never smuggle `finding_updates` or direct verdicts.
    """

    model_config = ConfigDict(extra="forbid")

    reasoning_thought: str = ""
    plan: AuditPlan
    hypothesis_proposals: list[HypothesisProposal] = Field(default_factory=list)
    transition_hint: bool = False
