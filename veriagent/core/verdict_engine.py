"""Deterministic Verdict Engine for L1/L2/L3 evidence levels & verdicts (ADR D3, D11).

LLMs must never write `finding_updates` or directly assign CONFIRMED / REJECTED.
This module computes verification_level and final HypothesisStatus strictly from
CoverageReport, ToolRun records, and Evidence objects.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from veriagent.schemas import (
    AuditFinding,
    CoverageReport,
    Evidence,
    EvidenceType,
    HypothesisStatus,
    Impact,
    Likelihood,
    ToolRun,
    ToolRunStatus,
    VerificationLevel,
    VulnerabilityHypothesis,
)

_DEFENSIVE_TEST_NAME_RE = re.compile(
    r"(?:cannot|is_?rejected|rejected|reverts?\b|blocked|prevented|prevents|"
    r"protected|guarded|denied|disallowed|not_?vulnerable|fails_?on_?unauthorized|"
    r"only_?owner_?enforced|access_?denied|^testfail)",
    re.IGNORECASE,
)


def is_valid_l3_poc_evidence(ev: Evidence) -> bool:
    """Return True iff `ev` is an honest exploit-reproducing PoC (never a defensive guard test)."""
    if ev.evidence_type != EvidenceType.POC_TEST:
        return False
    if ev.content.get("poc_lint_passed") is not True:
        return False
    if ev.content.get("passed") is not True:
        return False
    if ev.content.get("exploit_reproduced") is False:
        return False
    if ev.content.get("is_defensive_test") is True:
        return False
    if ev.content.get("guard_proved") is True or bool(ev.content.get("reverted_at_guard")):
        return False
    match_test = str(ev.content.get("match_test") or "")
    return not (
        match_test
        and _DEFENSIVE_TEST_NAME_RE.search(match_test)
        and ev.content.get("exploit_reproduced") is not True
    )


class VerdictDecision(BaseModel):
    hypothesis_id: str
    status: HypothesisStatus
    verification_level: VerificationLevel | None = None
    can_conclude: bool
    reason: str
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    independent_static_engines: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class VerdictEngine:
    """Code-owned deterministic evaluator for verification levels and final verdicts."""

    def evaluate(
        self,
        hypothesis: VulnerabilityHypothesis,
        coverage: CoverageReport,
        tool_runs: list[ToolRun],
        evidences: list[Evidence],
        *,
        budget_exceeded: bool = False,
        unrecoverable_error: str | None = None,
    ) -> VerdictDecision:
        limitations = [
            f"{r.full_tool_name}: {r.status.value} ({r.summary})"
            for r in tool_runs
            if r.status in {ToolRunStatus.FAILED, ToolRunStatus.ERROR, ToolRunStatus.TIMEOUT}
        ]
        if unrecoverable_error:
            limitations.append(unrecoverable_error)

        # 1. Classify evidence into L3 / L2 / L1 strictly from tool-generated records
        l3_ids: list[str] = []
        l2_ids: list[str] = []
        l1_ids: list[str] = []
        static_engines: set[str] = set()

        for ev in evidences:
            if ev.evidence_type == EvidenceType.POC_TEST:
                if is_valid_l3_poc_evidence(ev):
                    l3_ids.append(ev.evidence_id)

            elif ev.evidence_type == EvidenceType.FUZZ_COUNTEREXAMPLE:
                lint_ok = ev.content.get("poc_lint_passed") is True
                reproduced = ev.content.get("violated") is True or bool(
                    ev.content.get("counterexample")
                )
                if lint_ok and reproduced:
                    l3_ids.append(ev.evidence_id)

            elif ev.evidence_type == EvidenceType.CODE_TRACE:
                if (
                    ev.content.get("reachable_from_public") is True
                    and ev.content.get("guard_blocks_attack") is not True
                ):
                    l2_ids.append(ev.evidence_id)

            elif (
                ev.evidence_type == EvidenceType.STATIC_ALERT
                and ev.location.intersects(hypothesis.target_location)
                and ev.content.get("line_verified", True) is True
            ):
                l1_ids.append(ev.evidence_id)
                engine = ev.source_tool.split(".", 1)[0]
                static_engines.add(engine)

        independent_engines = sorted(static_engines)
        highest_level: VerificationLevel | None = (
            VerificationLevel.L3
            if l3_ids
            else (VerificationLevel.L2 if l2_ids else (VerificationLevel.L1 if l1_ids else None))
        )

        # 2. Enforce Coverage Gate pre-condition (ADR D2, D3)
        if not coverage.complete:
            reason = (
                "BUDGET_EXCEEDED"
                if budget_exceeded
                else f"CoverageGate incomplete; missing: {', '.join(coverage.missing_tools)}"
            )
            return VerdictDecision(
                hypothesis_id=hypothesis.hypothesis_id,
                status=HypothesisStatus.UNVERIFIED,
                verification_level=highest_level,
                can_conclude=False,
                reason=reason,
                supporting_evidence_ids=sorted(set(l3_ids + l2_ids + l1_ids)),
                independent_static_engines=independent_engines,
                limitations=limitations + [f"Missing tool: {t}" for t in coverage.missing_tools],
            )

        # 3. Full coverage achieved -> apply deterministic verdict rules
        if l3_ids:
            return VerdictDecision(
                hypothesis_id=hypothesis.hypothesis_id,
                status=HypothesisStatus.CONFIRMED,
                verification_level=VerificationLevel.L3,
                can_conclude=True,
                reason="Reproduced by dynamic PoC or fuzz counterexample passing PoC Lint (L3)",
                supporting_evidence_ids=sorted(set(l3_ids + l2_ids + l1_ids)),
                independent_static_engines=independent_engines,
                limitations=limitations,
            )

        if l2_ids and len(independent_engines) >= 2:
            return VerdictDecision(
                hypothesis_id=hypothesis.hypothesis_id,
                status=HypothesisStatus.CONFIRMED,
                verification_level=VerificationLevel.L2,
                can_conclude=True,
                reason=(
                    "Confirmed via public-entrypoint trace (L2) corroborated by "
                    f"{len(independent_engines)} independent static engines (L1)"
                ),
                supporting_evidence_ids=sorted(set(l2_ids + l1_ids)),
                independent_static_engines=independent_engines,
                limitations=limitations,
            )

        guard_proof_ids = [
            ev.evidence_id
            for ev in evidences
            if ev.content.get("guard_proved") is True
            or bool(ev.content.get("reverted_at_guard"))
            or ev.content.get("auth_verdict") == "protected"
            or ev.content.get("reachable_from_public") is False
        ]
        if guard_proof_ids:
            return VerdictDecision(
                hypothesis_id=hypothesis.hypothesis_id,
                status=HypothesisStatus.REJECTED,
                verification_level=highest_level,
                can_conclude=True,
                reason="Valid guard or unreachability proved by tool evidence after full coverage",
                supporting_evidence_ids=sorted(set(guard_proof_ids)),
                independent_static_engines=independent_engines,
                limitations=limitations,
            )

        if budget_exceeded:
            unverified_reason = "BUDGET_EXCEEDED"
        elif unrecoverable_error:
            unverified_reason = unrecoverable_error
        else:
            unverified_reason = "Insufficient evidence to confirm or reject after full coverage"

        return VerdictDecision(
            hypothesis_id=hypothesis.hypothesis_id,
            status=HypothesisStatus.UNVERIFIED,
            verification_level=highest_level,
            can_conclude=True,
            reason=unverified_reason,
            supporting_evidence_ids=sorted(set(l3_ids + l2_ids + l1_ids)),
            independent_static_engines=independent_engines,
            limitations=limitations,
        )

    def build_audit_finding(
        self,
        hypothesis: VulnerabilityHypothesis,
        verdict: VerdictDecision,
        *,
        title: str,
        impact: Impact,
        likelihood: Likelihood,
        description: str,
        recommendation: str,
    ) -> AuditFinding:
        """Promote a non-rejected VerdictDecision into a code-owned AuditFinding."""
        if verdict.status == HypothesisStatus.REJECTED:
            raise ValueError("Cannot create an AuditFinding from a REJECTED verdict")
        if verdict.verification_level is None:
            raise ValueError("AuditFinding requires a non-null verification_level")
        if not verdict.supporting_evidence_ids:
            raise ValueError("AuditFinding requires at least one supporting evidence_id")

        return AuditFinding(
            hypothesis_id=hypothesis.hypothesis_id,
            title=title,
            vulnerability_type=hypothesis.vulnerability_type,
            standard_ids=list(hypothesis.standard_ids),
            impact=impact,
            likelihood=likelihood,
            verification_level=verdict.verification_level,
            status=verdict.status,
            location=hypothesis.target_location,
            description=description,
            evidence_ids=list(verdict.supporting_evidence_ids),
            recommendation=recommendation,
            limitations=list(verdict.limitations),
        )
