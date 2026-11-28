"""Unit tests for system-generated ULID IDs and vulnerability taxonomy (ADR D11)."""

import pytest
from veriagent.schemas import (
    VULNERABILITY_STANDARD_MAP,
    Impact,
    Likelihood,
    Severity,
    VulnerabilityType,
    compute_severity,
    is_valid_prefixed_id,
    new_audit_id,
    new_evidence_id,
    new_finding_id,
    new_hypothesis_id,
    new_plan_id,
    new_run_id,
    new_step_id,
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
