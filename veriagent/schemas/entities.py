"""Core domain entities and hypothesis state machine (ADR D3, D6, D11)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, Field, model_validator

from veriagent.schemas.ids import (
    new_evidence_id,
    new_finding_id,
    new_hypothesis_id,
    new_run_id,
)
from veriagent.schemas.taxonomy import (
    Impact,
    Likelihood,
    Severity,
    VulnerabilityType,
    compute_severity,
    standard_ids_for,
)


def _normalize_path(raw: str) -> str:
    return PurePosixPath(raw.replace("\\", "/")).as_posix().lstrip("./")


class CodeLocation(BaseModel):
    file: str = Field(..., min_length=1)
    contract: str | None = None
    function: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _validate_line_range(self) -> CodeLocation:
        if (
            self.line_start is not None
            and self.line_end is not None
            and self.line_end < self.line_start
        ):
            raise ValueError("line_end must be >= line_start")
        return self

    def intersects(self, other: CodeLocation) -> bool:
        """Check whether two source locations overlap (used by ICoverageGate, ADR D2)."""
        self_file = _normalize_path(self.file)
        other_file = _normalize_path(other.file)
        if not (
            self_file == other_file
            or self_file.endswith(f"/{other_file}")
            or other_file.endswith(f"/{self_file}")
        ):
            return False

        if self.contract and other.contract and self.contract != other.contract:
            return False
        if self.function and other.function:
            self_fn = self.function.split("(")[0]
            other_fn = other.function.split("(")[0]
            if self_fn != other_fn:
                return False

        if self.line_start is not None and other.line_start is not None:
            self_end = self.line_end if self.line_end is not None else self.line_start
            other_end = other.line_end if other.line_end is not None else other.line_start
            if self_end < other.line_start or other_end < self.line_start:
                return False

        return True


class ContractSummary(BaseModel):
    name: str
    file: str
    inherits: list[str] = Field(default_factory=list)
    state_variables: list[str] = Field(default_factory=list)
    functions: list[str] = Field(default_factory=list)


class ContractContext(BaseModel):
    project_root: str
    solidity_version: str = "unknown"
    contracts: list[ContractSummary] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    external_calls: list[dict[str, Any]] = Field(default_factory=list)
    code_snippets: dict[str, str] = Field(default_factory=dict)


class ToolRunStatus(StrEnum):
    OK = "ok"
    NOT_APPLICABLE = "not_applicable"
    FAILED = "failed"
    ERROR = "error"
    TIMEOUT = "timeout"


class ToolRun(BaseModel):
    run_id: str = Field(default_factory=new_run_id)
    server: str
    tool: str
    tool_version: str = "unknown"
    args_hash: str
    workspace_epoch: int = Field(default=0, ge=0)
    hypothesis_id: str | None = None
    target_location: CodeLocation | None = None
    status: ToolRunStatus
    summary: str = ""
    not_applicable_reason: str | None = None
    resource_uri: str | None = None
    sha256: str | None = None
    duration_ms: int = Field(default=0, ge=0)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _validate_not_applicable(self) -> ToolRun:
        if self.status == ToolRunStatus.NOT_APPLICABLE and not self.not_applicable_reason:
            raise ValueError("not_applicable ToolRun must include not_applicable_reason")
        return self

    @property
    def full_tool_name(self) -> str:
        return f"{self.server}.{self.tool}"


class EvidenceType(StrEnum):
    STATIC_ALERT = "STATIC_ALERT"
    CODE_TRACE = "CODE_TRACE"
    POC_TEST = "POC_TEST"
    FUZZ_COUNTEREXAMPLE = "FUZZ_COUNTEREXAMPLE"


class Evidence(BaseModel):
    """Independent technical evidence; linked N-to-N to hypotheses via hypothesis_evidence."""

    evidence_id: str = Field(default_factory=new_evidence_id)
    evidence_type: EvidenceType
    source_tool: str
    run_id: str
    location: CodeLocation
    content: dict[str, Any] = Field(default_factory=dict)
    resource_uri: str | None = None
    sha256: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class VerificationLevel(StrEnum):
    L1 = "L1"  # Rule-matched
    L2 = "L2"  # Traced
    L3 = "L3"  # Reproduced


class HypothesisStatus(StrEnum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    STALE = "STALE"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    UNVERIFIED = "UNVERIFIED"


VALID_HYPOTHESIS_TRANSITIONS: dict[HypothesisStatus, frozenset[HypothesisStatus]] = {
    HypothesisStatus.OPEN: frozenset(
        {
            HypothesisStatus.IN_PROGRESS,
            HypothesisStatus.STALE,
            HypothesisStatus.UNVERIFIED,
        }
    ),
    HypothesisStatus.STALE: frozenset(
        {
            HypothesisStatus.IN_PROGRESS,
            HypothesisStatus.UNVERIFIED,
        }
    ),
    HypothesisStatus.IN_PROGRESS: frozenset(
        {
            HypothesisStatus.CONFIRMED,
            HypothesisStatus.REJECTED,
            HypothesisStatus.UNVERIFIED,
            HypothesisStatus.STALE,
        }
    ),
    HypothesisStatus.CONFIRMED: frozenset({HypothesisStatus.STALE}),
    HypothesisStatus.REJECTED: frozenset({HypothesisStatus.STALE}),
    HypothesisStatus.UNVERIFIED: frozenset(
        {
            HypothesisStatus.IN_PROGRESS,
            HypothesisStatus.STALE,
        }
    ),
}


def validate_hypothesis_transition(
    current: HypothesisStatus,
    target: HypothesisStatus,
) -> None:
    """Enforce valid HypothesisStatus state transitions in code (ADR D11)."""
    if current == target:
        return
    allowed = VALID_HYPOTHESIS_TRANSITIONS[current]
    if target not in allowed:
        raise ValueError(
            f"Invalid hypothesis transition: {current.value} -> {target.value} "
            f"(allowed: {sorted(s.value for s in allowed)})"
        )


class VulnerabilityHypothesis(BaseModel):
    hypothesis_id: str = Field(default_factory=new_hypothesis_id)
    vulnerability_type: VulnerabilityType
    standard_ids: list[str] = Field(default_factory=list)
    target_location: CodeLocation
    trigger_condition: str = Field(..., min_length=1)
    status: HypothesisStatus = HypothesisStatus.OPEN
    evidence_ids: list[str] = Field(default_factory=list)
    verification_level: VerificationLevel | None = None
    unverified_reason: str | None = None

    @model_validator(mode="after")
    def _populate_standards(self) -> VulnerabilityHypothesis:
        if not self.standard_ids:
            self.standard_ids = standard_ids_for(self.vulnerability_type)
        return self

    def transition_to(self, target: HypothesisStatus) -> None:
        validate_hypothesis_transition(self.status, target)
        self.status = target


class AuditFinding(BaseModel):
    """Code-owned security finding derived from verified hypotheses (ADR D3, D11)."""

    finding_id: str = Field(default_factory=new_finding_id)
    hypothesis_id: str
    title: str = Field(..., min_length=1)
    vulnerability_type: VulnerabilityType
    standard_ids: list[str] = Field(default_factory=list)
    impact: Impact
    likelihood: Likelihood
    severity: Severity | None = None
    verification_level: VerificationLevel
    status: HypothesisStatus
    location: CodeLocation
    description: str = Field(..., min_length=1)
    evidence_ids: list[str] = Field(..., min_length=1)
    recommendation: str = Field(..., min_length=1)
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _enforce_code_owned_fields(self) -> AuditFinding:
        if self.status not in {HypothesisStatus.CONFIRMED, HypothesisStatus.UNVERIFIED}:
            raise ValueError("AuditFinding status must be CONFIRMED or UNVERIFIED")
        if not self.standard_ids:
            self.standard_ids = standard_ids_for(self.vulnerability_type)
        computed = compute_severity(self.impact, self.likelihood)
        if self.severity is not None and self.severity != computed:
            raise ValueError(
                f"Severity {self.severity.value} does not match matrix result {computed.value}"
            )
        self.severity = computed
        return self
