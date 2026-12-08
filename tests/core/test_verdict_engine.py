"""Unit tests for deterministic VerdictEngine (L1/L2/L3 & verdicts, ADR D3, D11)."""

import pytest
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.schemas import (
    CodeLocation,
    CoverageReport,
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
)


def _hyp() -> VulnerabilityHypothesis:
    return VulnerabilityHypothesis(
        hypothesis_id="HYP-01",
        vulnerability_type=VulnerabilityType.REENTRANCY,
        target_location=CodeLocation(
            file="src/Vault.sol",
            contract="Vault",
            function="withdraw",
            line_start=10,
            line_end=25,
        ),
        trigger_condition="Callback re-enters withdraw()",
    )


def _ev(
    ev_type: EvidenceType,
    source_tool: str,
    content: dict,
    *,
    file: str = "src/Vault.sol",
    function: str = "withdraw",
) -> Evidence:
    return Evidence(
        evidence_type=ev_type,
        source_tool=source_tool,
        run_id="RUN-1",
        location=CodeLocation(
            file=file, contract="Vault", function=function, line_start=12, line_end=18
        ),
        content=content,
    )


def test_incomplete_coverage_cannot_conclude_even_with_l3_evidence() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    incomplete = CoverageReport(
        hypothesis_id=hyp.hypothesis_id, complete=False, missing_tools=["beta.scan"]
    )
    poc_ev = _ev(EvidenceType.POC_TEST, "gamma.run_test", {"passed": True, "poc_lint_passed": True})

    decision = engine.evaluate(hyp, incomplete, [], [poc_ev])
    assert decision.can_conclude is False
    assert decision.status == HypothesisStatus.UNVERIFIED
    assert decision.verification_level == VerificationLevel.L3
    assert "beta.scan" in decision.reason


def test_l3_poc_passing_lint_confirms_hypothesis_while_unlinted_stays_unverified() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)

    # PoC passed WITHOUT passing PoC Lint -> must NOT confirm!
    unlinted = _ev(
        EvidenceType.POC_TEST, "gamma.run_test", {"passed": True, "poc_lint_passed": False}
    )
    dec_unlinted = engine.evaluate(hyp, complete, [], [unlinted])
    assert dec_unlinted.status == HypothesisStatus.UNVERIFIED
    assert dec_unlinted.verification_level is None

    # PoC passed AND passed PoC Lint -> CONFIRMED at L3
    valid_poc = _ev(
        EvidenceType.POC_TEST, "gamma.run_test", {"passed": True, "poc_lint_passed": True}
    )
    dec_ok = engine.evaluate(hyp, complete, [], [valid_poc])
    assert dec_ok.can_conclude is True
    assert dec_ok.status == HypothesisStatus.CONFIRMED
    assert dec_ok.verification_level == VerificationLevel.L3

    finding = engine.build_audit_finding(
        hyp,
        dec_ok,
        title="Reentrancy in Vault.withdraw",
        impact=Impact.HIGH,
        likelihood=Likelihood.HIGH,
        description="Drains vault funds",
        recommendation="Use ReentrancyGuard",
    )
    assert finding.severity == Severity.CRITICAL
    assert finding.verification_level == VerificationLevel.L3


def test_l3_fuzz_counterexample_confirms_hypothesis() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)
    fuzz_ev = _ev(
        EvidenceType.FUZZ_COUNTEREXAMPLE,
        "omega.fuzz",
        {"poc_lint_passed": True, "violated": True, "counterexample": ["withdraw(100)"]},
    )

    decision = engine.evaluate(hyp, complete, [], [fuzz_ev])
    assert decision.status == HypothesisStatus.CONFIRMED
    assert decision.verification_level == VerificationLevel.L3


def test_l2_plus_two_independent_l1_engines_confirms_while_single_engine_stays_unverified() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)

    trace = _ev(EvidenceType.CODE_TRACE, "alpha.call_graph", {"reachable_from_public": True})
    alert_a = _ev(EvidenceType.STATIC_ALERT, "eng_a.scan", {"line_verified": True})
    alert_b = _ev(EvidenceType.STATIC_ALERT, "eng_b.scan", {"line_verified": True})

    # L2 + only 1 static engine -> UNVERIFIED (L2)
    dec_one = engine.evaluate(hyp, complete, [], [trace, alert_a])
    assert dec_one.status == HypothesisStatus.UNVERIFIED
    assert dec_one.verification_level == VerificationLevel.L2

    # L2 + 2 independent static engines -> CONFIRMED (L2)
    dec_two = engine.evaluate(hyp, complete, [], [trace, alert_a, alert_b])
    assert dec_two.status == HypothesisStatus.CONFIRMED
    assert dec_two.verification_level == VerificationLevel.L2
    assert dec_two.independent_static_engines == ["eng_a", "eng_b"]

    # L1 alone (even from 2 engines, without L2/L3) -> UNVERIFIED (L1)
    dec_l1_only = engine.evaluate(hyp, complete, [], [alert_a, alert_b])
    assert dec_l1_only.status == HypothesisStatus.UNVERIFIED
    assert dec_l1_only.verification_level == VerificationLevel.L1


def test_rejected_requires_full_coverage_and_guard_proof_and_cannot_become_finding() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)
    guard_ev = _ev(
        EvidenceType.CODE_TRACE,
        "gamma.run_test",
        {"reverted_at_guard": "nonReentrant", "guard_blocks_attack": True},
    )

    dec = engine.evaluate(hyp, complete, [], [guard_ev])
    assert dec.can_conclude is True
    assert dec.status == HypothesisStatus.REJECTED

    with pytest.raises(ValueError, match="REJECTED"):
        engine.build_audit_finding(
            hyp,
            dec,
            title="False positive",
            impact=Impact.LOW,
            likelihood=Likelihood.LOW,
            description="Guarded",
            recommendation="None",
        )


def test_budget_exceeded_and_failed_tool_limitations_recorded() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)
    failed_run = ToolRun(
        server="omega",
        tool="fuzz",
        args_hash="x",
        hypothesis_id=hyp.hypothesis_id,
        status=ToolRunStatus.FAILED,
        summary="Compiler mismatch",
    )

    dec = engine.evaluate(hyp, complete, [failed_run], [], budget_exceeded=True)
    assert dec.status == HypothesisStatus.UNVERIFIED
    assert dec.reason == "BUDGET_EXCEEDED"
    assert any("omega.fuzz: failed" in item for item in dec.limitations)


def test_defensive_guard_poc_never_confirms_l3_and_marks_rejected() -> None:
    engine = VerdictEngine()
    hyp = _hyp()
    complete = CoverageReport(hypothesis_id=hyp.hypothesis_id, complete=True)

    # Guard verification test passed -> REJECTED, NOT CONFIRMED L3!
    guard_poc = _ev(
        EvidenceType.POC_TEST,
        "gamma.run_test",
        {
            "passed": True,
            "poc_lint_passed": True,
            "exploit_reproduced": False,
            "is_defensive_test": True,
            "guard_proved": True,
            "reverted_at_guard": "test_UnprivilegedCallerCannotUpgradeProxy",
            "match_test": "test_UnprivilegedCallerCannotUpgradeProxy",
        },
    )
    dec_guard = engine.evaluate(hyp, complete, [], [guard_poc])
    assert dec_guard.status == HypothesisStatus.REJECTED
    assert dec_guard.verification_level is None

    # Legacy defensive test name without exploit_reproduced=True must NOT confirm L3
    defensive_named = _ev(
        EvidenceType.POC_TEST,
        "gamma.run_test",
        {
            "passed": True,
            "poc_lint_passed": True,
            "match_test": "test_UnprivilegedUpgradeIsRejected",
        },
    )
    dec_named = engine.evaluate(hyp, complete, [], [defensive_named])
    assert dec_named.status == HypothesisStatus.UNVERIFIED
    assert dec_named.verification_level is None
