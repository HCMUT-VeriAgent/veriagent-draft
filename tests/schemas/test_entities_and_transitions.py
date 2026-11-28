"""Unit tests for core entities, location intersection, and HypothesisStatus transitions."""

import pytest
from pydantic import ValidationError
from veriagent.schemas import (
    AuditFinding,
    CodeLocation,
    Evidence,
    EvidenceType,
    HypothesisStatus,
    Impact,
    Likelihood,
    Severity,
    ToolRun,
    ToolRunStatus,
    VerificationLevel,
    VulnerabilityHypothesis,
    VulnerabilityType,
    validate_hypothesis_transition,
)


def test_code_location_intersects() -> None:
    hyp_loc = CodeLocation(
        file="src/Vault.sol", contract="Vault", function="withdraw", line_start=10, line_end=20
    )
    overlapping = CodeLocation(
        file="./src/Vault.sol",
        contract="Vault",
        function="withdraw(uint256)",
        line_start=15,
        line_end=25,
    )
    disjoint_lines = CodeLocation(
        file="src/Vault.sol", contract="Vault", function="withdraw", line_start=30, line_end=40
    )
    other_file = CodeLocation(
        file="src/Token.sol", contract="Vault", function="withdraw", line_start=10, line_end=20
    )

    assert hyp_loc.intersects(overlapping)
    assert not hyp_loc.intersects(disjoint_lines)
    assert not hyp_loc.intersects(other_file)


def test_hypothesis_transitions_enforced() -> None:
    hyp = VulnerabilityHypothesis(
        vulnerability_type=VulnerabilityType.REENTRANCY,
        target_location=CodeLocation(file="src/Vault.sol", contract="Vault", function="withdraw"),
        trigger_condition="Callback re-enters withdraw before balance update",
    )
    assert hyp.status == HypothesisStatus.OPEN
    assert "SWC-107" in hyp.standard_ids

    hyp.transition_to(HypothesisStatus.IN_PROGRESS)
    hyp.transition_to(HypothesisStatus.REJECTED)

    with pytest.raises(ValueError, match="Invalid hypothesis transition"):
        hyp.transition_to(HypothesisStatus.CONFIRMED)

    # Code change can still mark a concluded hypothesis STALE for re-verification (ADR D6)
    hyp.transition_to(HypothesisStatus.STALE)
    hyp.transition_to(HypothesisStatus.IN_PROGRESS)
    hyp.transition_to(HypothesisStatus.CONFIRMED)


def test_validate_transition_rejects_open_to_confirmed_directly() -> None:
    with pytest.raises(ValueError):
        validate_hypothesis_transition(HypothesisStatus.OPEN, HypothesisStatus.CONFIRMED)


def test_tool_run_not_applicable_requires_reason() -> None:
    with pytest.raises(ValidationError):
        ToolRun(
            server="onchain",
            tool="anvil_fork_call",
            args_hash="abc",
            status=ToolRunStatus.NOT_APPLICABLE,
        )

    valid = ToolRun(
        server="onchain",
        tool="anvil_fork_call",
        args_hash="abc",
        status=ToolRunStatus.NOT_APPLICABLE,
        not_applicable_reason="No OnchainTarget configured",
    )
    assert valid.full_tool_name == "onchain.anvil_fork_call"


def test_audit_finding_computes_severity_and_requires_evidence() -> None:
    ev = Evidence(
        evidence_type=EvidenceType.POC_TEST,
        source_tool="foundry.run_test",
        run_id="RUN-01",
        location=CodeLocation(file="src/Vault.sol", contract="Vault", function="withdraw"),
        content={"passed": True},
    )
    finding = AuditFinding(
        hypothesis_id="HYP-01",
        title="Reentrancy in Vault.withdraw",
        vulnerability_type=VulnerabilityType.REENTRANCY,
        impact=Impact.HIGH,
        likelihood=Likelihood.HIGH,
        verification_level=VerificationLevel.L3,
        status=HypothesisStatus.CONFIRMED,
        location=ev.location,
        description="External call before balance update allows draining funds.",
        evidence_ids=[ev.evidence_id],
        recommendation="Apply Checks-Effects-Interactions and ReentrancyGuard.",
    )
    assert finding.severity == Severity.CRITICAL
    roundtrip = AuditFinding.model_validate_json(finding.model_dump_json())
    assert roundtrip.finding_id == finding.finding_id

    with pytest.raises(ValidationError):
        AuditFinding(
            hypothesis_id="HYP-01",
            title="Mismatch severity",
            vulnerability_type=VulnerabilityType.REENTRANCY,
            impact=Impact.LOW,
            likelihood=Likelihood.LOW,
            severity=Severity.CRITICAL,
            verification_level=VerificationLevel.L3,
            status=HypothesisStatus.CONFIRMED,
            location=ev.location,
            description="Should fail matrix check",
            evidence_ids=[ev.evidence_id],
            recommendation="Fix",
        )
