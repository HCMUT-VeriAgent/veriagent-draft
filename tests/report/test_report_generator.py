"""Unit tests for ReportGenerator (IAuditReport) and CLI report arguments (Step 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from veriagent.cli.main import build_parser
from veriagent.core.interfaces import IAuditReport
from veriagent.memory.trace_logger import TraceLogger, hash_prompt
from veriagent.report.generator import ReportGenerator
from veriagent.schemas import (
    AuditFinding,
    AuditSessionOutput,
    CodeLocation,
    Evidence,
    EvidenceType,
    HypothesisStatus,
    Impact,
    Likelihood,
    SessionStatus,
    VerificationLevel,
    VulnerabilityType,
)


def _sample_session_output() -> tuple[AuditSessionOutput, Evidence, Evidence]:
    ev_poc = Evidence(
        evidence_id="ev_poc_001",
        evidence_type=EvidenceType.POC_TEST,
        source_tool="foundry.run_poc",
        run_id="run_001",
        location=CodeLocation(
            file="contracts/Vault.sol",
            contract="Vault",
            function="withdraw",
            line_start=42,
            line_end=55,
        ),
        content={"passed": True, "assertions": 2},
        resource_uri="veriagent://runs/run_001/poc.json",
        sha256="abc123def456",
    )
    ev_static = Evidence(
        evidence_id="ev_static_002",
        evidence_type=EvidenceType.STATIC_ALERT,
        source_tool="slither.analyze",
        run_id="run_002",
        location=CodeLocation(
            file="contracts/Vault.sol",
            contract="Vault",
            function="setFee",
            line_start=70,
            line_end=74,
        ),
        content={"check": "unprotected-upgrade"},
        resource_uri="veriagent://runs/run_002/slither.json",
        sha256="fedcba987654",
    )

    finding_high = AuditFinding(
        finding_id="fnd_001",
        hypothesis_id="hyp_001",
        title="Reentrancy in Vault.withdraw",
        vulnerability_type=VulnerabilityType.REENTRANCY,
        impact=Impact.HIGH,
        likelihood=Likelihood.HIGH,
        verification_level=VerificationLevel.L3,
        status=HypothesisStatus.CONFIRMED,
        location=ev_poc.location,
        description="External ETH transfer precedes balance update.",
        evidence_ids=[ev_poc.evidence_id],
        recommendation="Apply checks-effects-interactions and ReentrancyGuard.",
    )
    finding_low = AuditFinding(
        finding_id="fnd_002",
        hypothesis_id="hyp_002",
        title="Missing fee upper bound check",
        vulnerability_type=VulnerabilityType.LOGIC_ERROR,
        impact=Impact.LOW,
        likelihood=Likelihood.MEDIUM,
        verification_level=VerificationLevel.L1,
        status=HypothesisStatus.UNVERIFIED,
        location=ev_static.location,
        description="Fee validation could not be reproduced dynamically.",
        evidence_ids=[ev_static.evidence_id, "ev_missing_999"],
        recommendation="Enforce MAX_FEE constant in setFee().",
        limitations=["PoC verification skipped due to step budget"],
    )

    output = AuditSessionOutput(
        audit_id="aud_test_report_01",
        status=SessionStatus.COMPLETED,
        termination_reason="all_hypotheses_processed",
        findings=[finding_low, finding_high],
        evidence_records=[ev_poc, ev_static],
        execution_summary={"steps_executed": 12},
    )
    return output, ev_poc, ev_static


def test_report_generator_satisfies_protocol_and_cross_checks(tmp_path: Path) -> None:
    trace_file = tmp_path / "trace.jsonl"
    logger = TraceLogger(trace_file)
    logger.log_llm_call(
        audit_id="aud_test_report_01",
        model="gpt-4o",
        prompt_hash=hash_prompt("sys+user"),
        input_tokens=1200,
        output_tokens=300,
        cost_usd=0.015,
        latency_ms=420,
    )
    logger.log_mcp_call(
        audit_id="aud_test_report_01",
        server="foundry",
        tool="run_poc",
        args_hash="a1b2",
        status="ok",
        duration_ms=850,
        cached=False,
    )

    out_dir = tmp_path / "reports"
    reporter = ReportGenerator(output_dir=out_dir, trace_path=trace_file)
    assert isinstance(reporter, IAuditReport)

    session_output, ev_poc, _ = _sample_session_output()
    paths = reporter.generate_report(session_output, ["md", "json"])
    assert set(paths.keys()) == {"markdown", "json"}
    assert paths["markdown"].is_file()
    assert paths["json"].is_file()

    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["audit_id"] == "aud_test_report_01"
    assert payload["summary"]["total_findings"] == 2
    assert payload["summary"]["confirmed_findings"] == 1
    assert payload["summary"]["unverified_findings"] == 1
    assert payload["summary"]["by_verification_level"] == {"L1": 1, "L2": 0, "L3": 1}
    assert payload["telemetry"]["trace_available"] is True
    assert payload["telemetry"]["total_tokens"] == 1500
    assert payload["telemetry"]["total_cost_usd"] == pytest.approx(0.015)

    # Sorted by Severity (CRITICAL before LOW)
    assert payload["findings"][0]["finding_id"] == "fnd_001"
    assert payload["findings"][0]["verification_level"] == "L3"
    assert payload["findings"][0]["linked_evidence"][0]["sha256"] == ev_poc.sha256
    assert payload["findings"][1]["missing_evidence_ids"] == ["ev_missing_999"]

    md_text = paths["markdown"].read_text(encoding="utf-8")
    assert "Reentrancy in Vault.withdraw" in md_text
    assert "`L3`" in md_text
    assert "veriagent://runs/run_001/poc.json" in md_text
    assert "`ev_missing_999` | `MISSING`" in md_text
    assert "$0.015000" in md_text


def test_report_generator_without_trace_and_invalid_formats(tmp_path: Path) -> None:
    reporter = ReportGenerator(output_dir=tmp_path / "reports")
    session_output, _, _ = _sample_session_output()

    with pytest.raises(ValueError, match="At least one"):
        reporter.generate_report(session_output, [])
    with pytest.raises(ValueError, match="Unsupported report format"):
        reporter.generate_report(session_output, ["pdf"])

    paths = reporter.generate_report(session_output, ["json"])
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["telemetry"]["trace_available"] is False
    assert payload["telemetry"]["total_tokens"] == 0


def test_cli_parser_accepts_report_options(tmp_path: Path) -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "audit",
            str(tmp_path),
            "--report-dir",
            str(tmp_path / "out"),
            "--report-formats",
            "json",
            "md",
        ]
    )
    assert args.report_dir == str(tmp_path / "out")
    assert args.report_formats == ["json", "md"]
