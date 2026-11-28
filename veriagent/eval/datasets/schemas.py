"""Pydantic schemas for SmartBugs-curated, DVD, and public audit ground truth (ADR D8)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, model_validator

from veriagent.schemas import CodeLocation, Severity, VulnerabilityType


class BenchmarkSuite(StrEnum):
    SMARTBUGS_CURATED = "smartbugs_curated"
    DAMN_VULNERABLE_DEFI = "damn_vulnerable_defi"
    PUBLIC_AUDIT = "public_audit"


class GroundTruthBug(BaseModel):
    """Single labeled vulnerability entry in a benchmark contract/project."""

    bug_id: str = Field(..., min_length=1)
    vulnerability_type: VulnerabilityType
    raw_category: str = ""
    file: str = Field(..., min_length=1)
    contract: str | None = None
    function: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    severity: Severity | None = None
    description: str = ""

    @model_validator(mode="after")
    def _validate_lines(self) -> GroundTruthBug:
        if (
            self.line_start is not None
            and self.line_end is not None
            and self.line_end < self.line_start
        ):
            raise ValueError("line_end must be >= line_start")
        return self

    def to_code_location(self) -> CodeLocation:
        return CodeLocation(
            file=self.file,
            contract=self.contract,
            function=self.function,
            line_start=self.line_start,
            line_end=self.line_end,
        )


class BenchmarkCase(BaseModel):
    """One contract or protocol target in a benchmark dataset."""

    case_id: str = Field(..., min_length=1)
    suite: BenchmarkSuite
    name: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    solc_version: str = "unknown"
    ground_truth: list[GroundTruthBug] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BenchmarkDataset(BaseModel):
    """Collection of benchmark cases belonging to one evaluation suite."""

    suite: BenchmarkSuite
    cases: list[BenchmarkCase] = Field(default_factory=list)
    version: str = "1.0"
