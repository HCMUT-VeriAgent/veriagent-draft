"""Unit tests for eval dataset loaders, category normalizer, and 1-to-1 matcher (Step 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from veriagent.eval.datasets import (
    BenchmarkSuite,
    GroundTruthBug,
    load_damn_vulnerable_defi,
    load_dataset,
    load_public_audit_manifest,
    load_smartbugs_curated,
    normalize_category,
)
from veriagent.eval.matcher import (
    MatchGranularity,
    PredictedFinding,
    match_findings,
)
from veriagent.schemas import (
    AuditFinding,
    AuditSessionOutput,
    CodeLocation,
    HypothesisStatus,
    Impact,
    Likelihood,
    SessionStatus,
    VerificationLevel,
    VulnerabilityType,
)


def test_normalize_category_mappings_and_strict_mode() -> None:
    assert normalize_category("reentrancy") == VulnerabilityType.REENTRANCY
    assert normalize_category("integer_overflow") == VulnerabilityType.ARITHMETIC
    assert (
        normalize_category("unchecked_low_level_calls")
        == VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL
    )
    assert normalize_category("tod") == VulnerabilityType.FRONT_RUNNING
    assert normalize_category("timestamp_dependency") == VulnerabilityType.TIME_MANIPULATION
    assert normalize_category("price_manipulation") == VulnerabilityType.ORACLE_MANIPULATION
    assert normalize_category("flashloan") == VulnerabilityType.FLASH_LOAN
    assert normalize_category("storage_collision") == VulnerabilityType.PROXY_STORAGE_COLLISION
    assert normalize_category("other") == VulnerabilityType.LOGIC_ERROR

    with pytest.raises(ValueError, match="Unknown vulnerability category"):
        normalize_category("totally_invented_bug_type", strict=True)


def test_dataset_loaders_for_smartbugs_dvd_and_public_audit(tmp_path: Path) -> None:
    sb_manifest = tmp_path / "vulnerabilities.json"
    sb_manifest.write_text(
        json.dumps(
            [
                {
                    "name": "simple_dao",
                    "path": "reentrancy/simple_dao.sol",
                    "pragma": "^0.4.24",
                    "vulnerabilities": [
                        {
                            "category": "reentrancy",
                            "lines": [18, 19, 20],
                            "function": "withdraw",
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    sb_dataset = load_smartbugs_curated(sb_manifest)
    assert sb_dataset.suite == BenchmarkSuite.SMARTBUGS_CURATED
    assert len(sb_dataset.cases) == 1
    bug = sb_dataset.cases[0].ground_truth[0]
    assert bug.vulnerability_type == VulnerabilityType.REENTRANCY
    assert bug.line_start == 18
    assert bug.line_end == 20
    assert bug.function == "withdraw"

    dvd_manifest = tmp_path / "dvd.json"
    dvd_manifest.write_text(
        json.dumps(
            {
                "version": "v4",
                "challenges": [
                    {
                        "name": "unstoppable",
                        "target_path": "src/unstoppable",
                        "main_file": "UnstoppableVault.sol",
                        "vulnerabilities": [
                            {
                                "category": "denial_of_service",
                                "contract": "UnstoppableVault",
                                "function": "flashLoan",
                                "line_start": 40,
                                "line_end": 48,
                                "severity": "HIGH",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    dvd_dataset = load_damn_vulnerable_defi(dvd_manifest)
    assert dvd_dataset.suite == BenchmarkSuite.DAMN_VULNERABLE_DEFI
    assert dvd_dataset.version == "v4"
    assert (
        dvd_dataset.cases[0].ground_truth[0].vulnerability_type
        == VulnerabilityType.DENIAL_OF_SERVICE
    )

    pub_manifest = tmp_path / "public.json"
    pub_manifest.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "case_id": "c4_pool_01",
                        "name": "Pool",
                        "target_path": "contracts/Pool.sol",
                        "ground_truth": [
                            {
                                "vulnerability_type": "ORACLE_MANIPULATION",
                                "function": "borrow",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    pub_dataset = load_dataset(BenchmarkSuite.PUBLIC_AUDIT, pub_manifest)
    assert pub_dataset.suite == BenchmarkSuite.PUBLIC_AUDIT
    assert pub_dataset.cases[0].case_id == "c4_pool_01"
    assert load_public_audit_manifest(pub_manifest).cases[0].ground_truth[0].function == "borrow"


def test_matcher_priority_strict_one_to_one_and_session_filter() -> None:
    gt = [
        GroundTruthBug(
            bug_id="gt_1",
            vulnerability_type=VulnerabilityType.REENTRANCY,
            file="src/Vault.sol",
            contract="Vault",
            function="withdraw",
            line_start=20,
            line_end=26,
        ),
        GroundTruthBug(
            bug_id="gt_2",
            vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
            file="src/Vault.sol",
            contract="Vault",
            function="setOwner",
            line_start=50,
            line_end=55,
        ),
    ]
    preds = [
        PredictedFinding(
            prediction_id="p_fn",
            vulnerability_type=VulnerabilityType.REENTRANCY,
            location=CodeLocation(file="Vault.sol", contract="Vault", function="withdraw(uint256)"),
        ),
        PredictedFinding(
            prediction_id="p_dup",
            vulnerability_type=VulnerabilityType.REENTRANCY,
            location=CodeLocation(file="Vault.sol", contract="Vault", line_start=22, line_end=24),
        ),
        PredictedFinding(
            prediction_id="p_line",
            vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
            location=CodeLocation(file="Vault.sol", line_start=48, line_end=52),
        ),
        PredictedFinding(
            prediction_id="p_wrong_lines",
            vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
            location=CodeLocation(file="Vault.sol", line_start=120, line_end=130),
        ),
    ]

    result = match_findings(gt, preds, line_tolerance=5)
    assert result.tp == 2
    assert result.fp == 2
    assert result.fn == 0
    assert result.precision == pytest.approx(0.5)
    assert result.recall == pytest.approx(1.0)
    pair_map = {pair.ground_truth_id: pair for pair in result.matched_pairs}
    assert pair_map["gt_1"].prediction_id == "p_fn"
    assert pair_map["gt_1"].granularity == MatchGranularity.FUNCTION
    assert pair_map["gt_2"].prediction_id == "p_line"
    assert pair_map["gt_2"].granularity == MatchGranularity.LINE_RANGE

    # Explicit conflicting function blocks fallback even if in the same file
    conflict_res = match_findings(
        [gt[0]],
        [
            PredictedFinding(
                prediction_id="p_other_fn",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                location=CodeLocation(file="Vault.sol", contract="Vault", function="deposit"),
            )
        ],
    )
    assert conflict_res.tp == 0
    assert conflict_res.fn == 1

    # Coarse file+contract fallback works when function & lines are absent
    coarse_res = match_findings(
        [gt[0]],
        [
            PredictedFinding(
                prediction_id="p_coarse",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                location=CodeLocation(file="Vault.sol", contract="Vault"),
            )
        ],
    )
    assert coarse_res.tp == 1
    assert coarse_res.matched_pairs[0].granularity == MatchGranularity.FILE_CONTRACT

    # Verified-only projection ignores UNVERIFIED findings
    session = AuditSessionOutput(
        audit_id="aud_match_01",
        status=SessionStatus.COMPLETED,
        termination_reason="done",
        findings=[
            AuditFinding(
                finding_id="fnd_confirmed",
                hypothesis_id="hyp_1",
                title="Confirmed bug",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                impact=Impact.HIGH,
                likelihood=Likelihood.HIGH,
                verification_level=VerificationLevel.L3,
                status=HypothesisStatus.CONFIRMED,
                location=CodeLocation(file="Vault.sol", function="withdraw"),
                description="desc",
                evidence_ids=["ev_1"],
                recommendation="fix",
            ),
            AuditFinding(
                finding_id="fnd_unverified",
                hypothesis_id="hyp_2",
                title="Unverified bug",
                vulnerability_type=VulnerabilityType.LOGIC_ERROR,
                impact=Impact.LOW,
                likelihood=Likelihood.LOW,
                verification_level=VerificationLevel.L1,
                status=HypothesisStatus.UNVERIFIED,
                location=CodeLocation(file="Vault.sol", function="fee"),
                description="desc",
                evidence_ids=["ev_2"],
                recommendation="fix",
            ),
        ],
    )
    assert len(PredictedFinding.from_session_output(session, verified_only=True)) == 1
    assert len(PredictedFinding.from_session_output(session, verified_only=False)) == 2
