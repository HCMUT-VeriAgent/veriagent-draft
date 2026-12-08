"""Unit tests for system-generated ULID IDs and vulnerability taxonomy (ADR D11)."""

import pytest
from veriagent.schemas import (
    VULNERABILITY_DEFAULT_RISK,
    VULNERABILITY_RECOMMENDATION_MAP,
    VULNERABILITY_STANDARD_MAP,
    Impact,
    Likelihood,
    Severity,
    VulnerabilityType,
    assess_impact_likelihood,
    compute_severity,
    is_valid_prefixed_id,
    new_audit_id,
    new_evidence_id,
    new_finding_id,
    new_hypothesis_id,
    new_plan_id,
    new_run_id,
    new_step_id,
    recommendation_for,
    standard_ids_for,
)


def test_prefixed_ulid_generators_unique_and_valid() -> None:
    generators = [
        (new_audit_id, "AUD"),
        (new_hypothesis_id, "HYP"),
        (new_evidence_id, "EV"),
        (new_run_id, "RUN"),
        (new_finding_id, "FND"),
        (new_step_id, "STP"),
        (new_plan_id, "PLN"),
    ]
    for fn, prefix in generators:
        first = fn()
        second = fn()
        assert first != second
        assert is_valid_prefixed_id(first, prefix)
        assert not is_valid_prefixed_id("HYP-not-a-ulid", "HYP")
        assert not is_valid_prefixed_id(first, "WRONG")


def test_all_vulnerability_types_mapped_to_standards() -> None:
    for vtype in VulnerabilityType:
        assert vtype in VULNERABILITY_STANDARD_MAP
        codes = standard_ids_for(vtype)
        assert len(codes) >= 1


@pytest.mark.parametrize(
    ("impact", "likelihood", "expected"),
    [
        (Impact.HIGH, Likelihood.HIGH, Severity.CRITICAL),
        (Impact.HIGH, Likelihood.MEDIUM, Severity.HIGH),
        (Impact.HIGH, Likelihood.LOW, Severity.MEDIUM),
        (Impact.MEDIUM, Likelihood.HIGH, Severity.HIGH),
        (Impact.MEDIUM, Likelihood.MEDIUM, Severity.MEDIUM),
        (Impact.MEDIUM, Likelihood.LOW, Severity.LOW),
        (Impact.LOW, Likelihood.HIGH, Severity.MEDIUM),
        (Impact.LOW, Likelihood.MEDIUM, Severity.LOW),
        (Impact.LOW, Likelihood.LOW, Severity.INFORMATIONAL),
    ],
)
def test_severity_matrix_complete(
    impact: Impact,
    likelihood: Likelihood,
    expected: Severity,
) -> None:
    assert compute_severity(impact, likelihood) == expected


def test_assess_impact_likelihood_and_recommendations_cover_all_types() -> None:
    for vtype in VulnerabilityType:
        assert vtype in VULNERABILITY_DEFAULT_RISK
        assert vtype in VULNERABILITY_RECOMMENDATION_MAP
        rec = recommendation_for(vtype, file="src/Target.sol", function="exec")
        assert "src/Target.sol (exec)" in rec
        assert not rec.startswith("Mitigate ")

    # Reentrancy L3 confirmed -> CRITICAL; L2 confirmed -> HIGH; unverified -> HIGH
    assert (
        compute_severity(
            *assess_impact_likelihood(
                VulnerabilityType.REENTRANCY, confirmed=True, verification_level="L3"
            )
        )
        == Severity.CRITICAL
    )
    assert (
        compute_severity(
            *assess_impact_likelihood(
                VulnerabilityType.REENTRANCY, confirmed=True, verification_level="L2"
            )
        )
        == Severity.HIGH
    )
    assert (
        compute_severity(
            *assess_impact_likelihood(
                VulnerabilityType.REENTRANCY, confirmed=False, verification_level="L1"
            )
        )
        == Severity.HIGH
    )

    # Unchecked low-level call L3 confirmed -> HIGH (not CRITICAL)
    imp, lik = assess_impact_likelihood(
        VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL, confirmed=True, verification_level="L3"
    )
    assert (imp, lik) == (Impact.MEDIUM, Likelihood.HIGH)
    assert compute_severity(imp, lik) == Severity.HIGH
