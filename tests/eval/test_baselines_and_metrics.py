"""Unit tests for eval baselines (chat_only, manual_tools) and N >= 3 metrics (Step 6)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from veriagent.eval.baselines import ChatOnlyBaseline, ManualToolsBaseline
from veriagent.eval.datasets import (
    BenchmarkCase,
    BenchmarkDataset,
    BenchmarkSuite,
    GroundTruthBug,
)
from veriagent.eval.matcher import PredictedFinding
from veriagent.eval.metrics import (
    AblationConfig,
    aggregate_runs,
    compute_run_metrics,
    evaluate_baseline_results,
    evaluate_repeated,
    evaluate_session_output,
    format_comparison_markdown,
)
from veriagent.schemas import (
    AuditFinding,
    AuditPhase,
    AuditSessionOutput,
    CodeLocation,
    Evidence,
    EvidenceType,
    ExecutionResult,
    HypothesisStatus,
    Impact,
    Likelihood,
    SessionStatus,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRunStatus,
    ToolSpec,
    VerificationLevel,
    VulnerabilityType,
)


class _FakeReasoning:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.calls.append({"system_prompt": system_prompt, "messages": messages, "tools": tools})
        text = self._responses.pop(0) if self._responses else '{"findings": []}'
        return {
            "text": text,
            "tool_calls": [],
            "usage": {
                "input_tokens": 500,
                "output_tokens": 120,
                "total_tokens": 620,
                "cost_usd": 0.008,
            },
        }


class _FakeHub:
    def __init__(self) -> None:
        self.called_tools: list[tuple[str, dict[str, Any]]] = []
        self._specs = [
            ToolSpec(
                server="echidna",
                name="fuzz",
                full_name="echidna.fuzz",
                description="Run Echidna fuzzing",
                input_schema={"properties": {"target": {"type": "string"}}},
                read_only_hint=True,
                meta=ToolMeta(
                    phases=[AuditPhase.VERIFY],
                    capability=ToolCapability.FUZZ,
                    stage=3,
                ),
            ),
            ToolSpec(
                server="slither",
                name="analyze",
                full_name="slither.analyze",
                description="Run Slither static analysis",
                input_schema={"properties": {"project_root": {"type": "string"}}},
                read_only_hint=True,
                meta=ToolMeta(
                    phases=[AuditPhase.RECON],
                    capability=ToolCapability.STATIC,
                    stage=2,
                ),
            ),
            ToolSpec(
                server="foundry",
                name="run_poc",
                full_name="foundry.run_poc",
                description="Execute PoC test (should be skipped by manual_tools)",
                input_schema={"properties": {"test_path": {"type": "string"}}},
                read_only_hint=False,
                destructive_hint=True,
                meta=ToolMeta(
                    phases=[AuditPhase.VERIFY],
                    capability=ToolCapability.DYNAMIC,
                    stage=3,
                ),
            ),
        ]

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
        if phase is None:
            return list(self._specs)
        return [s for s in self._specs if phase in s.meta.phases]

    async def get_tool(self, full_name: str) -> ToolSpec | None:
        for spec in self._specs:
            if spec.full_name == full_name:
                return spec
        return None

    async def initialize_server(self, server_name: str) -> str:
        return "1.0.0"

    async def call_tool(
        self,
        full_name: str,
        arguments: dict[str, Any],
        *,
        hypothesis_id: str | None = None,
        workspace_epoch: int = 0,
        timeout_override_s: float | None = None,
    ) -> ExecutionResult:
        self.called_tools.append((full_name, arguments))
        if full_name == "slither.analyze":
            return ExecutionResult(
                execution_id="exec_1",
                step_id="stp_1",
                tool_name=full_name,
                status=ToolRunStatus.OK,
                evidence=[
                    Evidence(
                        evidence_id="ev_slither_1",
                        evidence_type=EvidenceType.STATIC_ALERT,
                        source_tool=full_name,
                        run_id="run_1",
                        location=CodeLocation(
                            file="Vault.sol",
                            contract="Vault",
                            function="withdraw",
                            line_start=12,
                            line_end=18,
                        ),
                        content={"check": "reentrancy-eth", "category": "reentrancy"},
                    )
                ],
                output=ToolOutput(data={"detectors": []}),
            )
        return ExecutionResult(
            execution_id="exec_2",
            step_id="stp_2",
            tool_name=full_name,
            status=ToolRunStatus.OK,
            output=ToolOutput(
                data={
                    "findings": [
                        {
                            "category": "arithmetic",
                            "file": "Vault.sol",
                            "function": "mint",
                            "line": 30,
                        }
                    ]
                }
            ),
        )

    async def read_resource(self, server_name: str, uri: str) -> str:
        return ""

    async def close_all(self) -> None:
        return None


def _make_sample_case(tmp_path: Path) -> BenchmarkCase:
    sol_file = tmp_path / "Vault.sol"
    sol_file.write_text(
        "pragma solidity ^0.8.20;\ncontract Vault { function withdraw() external {} }\n",
        encoding="utf-8",
    )
    return BenchmarkCase(
        case_id="case_vault",
        suite=BenchmarkSuite.SMARTBUGS_CURATED,
        name="Vault",
        target_path=str(sol_file),
        ground_truth=[
            GroundTruthBug(
                bug_id="gt_reent",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                file="Vault.sol",
                contract="Vault",
                function="withdraw",
                line_start=12,
                line_end=18,
            )
        ],
    )


@pytest.mark.asyncio
async def test_chat_only_baseline_uses_no_tools_and_parses_findings(tmp_path: Path) -> None:
    case = _make_sample_case(tmp_path)
    reasoning = _FakeReasoning(
        [
            "```json\n"
            + json.dumps(
                {
                    "findings": [
                        {
                            "title": "Reentrancy in withdraw",
                            "vulnerability_type": "reentrancy",
                            "file": "Vault.sol",
                            "contract": "Vault",
                            "function": "withdraw",
                            "line_start": 14,
                            "line_end": 16,
                        }
                    ]
                }
            )
            + "\n```"
        ]
    )
    baseline = ChatOnlyBaseline(reasoning)
    res = await baseline.run_case(case, run_index=0)

    assert len(reasoning.calls) == 1
    assert reasoning.calls[0]["tools"] == []
    assert res.tool_calls == 0
    assert res.total_tokens == 620
    assert len(res.predictions) == 1
    assert res.predictions[0].vulnerability_type == VulnerabilityType.REENTRANCY
    assert res.predictions[0].verification_level is None


@pytest.mark.asyncio
async def test_manual_tools_baseline_discovers_tools_dynamically(tmp_path: Path) -> None:
    case = _make_sample_case(tmp_path)
    hub = _FakeHub()
    reasoning = _FakeReasoning(["Summary of 2 findings"])
    baseline = ManualToolsBaseline(hub, reasoning=reasoning)
    res = await baseline.run_case(case, run_index=1)

    # Executed in stage order (slither -> echidna); non-read-only foundry.run_poc skipped
    assert [name for name, _ in hub.called_tools] == ["slither.analyze", "echidna.fuzz"]
    assert hub.called_tools[0][1] == {"project_root": case.target_path}
    assert hub.called_tools[1][1] == {"target": case.target_path}
    assert res.tool_calls == 2
    assert len(res.predictions) == 2
    assert all(p.verification_level == VerificationLevel.L1 for p in res.predictions)
    assert res.total_tokens == 620


@pytest.mark.asyncio
async def test_metrics_ablation_min_runs_and_repeated_eval(tmp_path: Path) -> None:
    case = _make_sample_case(tmp_path)
    dataset = BenchmarkDataset(suite=BenchmarkSuite.SMARTBUGS_CURATED, cases=[case])

    session = AuditSessionOutput(
        audit_id="aud_eval_01",
        status=SessionStatus.COMPLETED,
        termination_reason="done",
        findings=[
            AuditFinding(
                finding_id="fnd_tp",
                hypothesis_id="hyp_tp",
                title="Reentrancy",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                impact=Impact.HIGH,
                likelihood=Likelihood.HIGH,
                verification_level=VerificationLevel.L3,
                status=HypothesisStatus.CONFIRMED,
                location=CodeLocation(file="Vault.sol", contract="Vault", function="withdraw"),
                description="Reentrancy confirmed via PoC",
                evidence_ids=["ev_1"],
                recommendation="Add guard",
            ),
            AuditFinding(
                finding_id="fnd_fp_confirmed",
                hypothesis_id="hyp_fp",
                title="False positive confirmed",
                vulnerability_type=VulnerabilityType.FLASH_LOAN,
                impact=Impact.MEDIUM,
                likelihood=Likelihood.LOW,
                verification_level=VerificationLevel.L2,
                status=HypothesisStatus.CONFIRMED,
                location=CodeLocation(file="Vault.sol", contract="Vault", function="deposit"),
                description="False alarm",
                evidence_ids=["ev_2"],
                recommendation="N/A",
            ),
        ],
        execution_summary={"cost_usd": 0.12, "total_tokens": 4500, "duration_ms": 1800},
    )

    full_metrics = evaluate_session_output(
        system_name="veriagent",
        run_index=0,
        ground_truth=case.ground_truth,
        session_output=session,
    )
    assert full_metrics.tp == 1
    assert full_metrics.fp == 1
    assert full_metrics.poc_pass_rate == pytest.approx(0.5)
    assert full_metrics.false_confirmed_rate == pytest.approx(0.5)

    no_poc_metrics = evaluate_session_output(
        system_name="veriagent",
        run_index=0,
        ground_truth=case.ground_truth,
        session_output=session,
        ablation=AblationConfig(disable_poc_verification=True),
    )
    assert no_poc_metrics.l3_count == 0
    assert no_poc_metrics.poc_pass_rate == pytest.approx(0.0)

    # Enforces N >= 3 repeated runs
    with pytest.raises(ValueError, match="at least 3"):
        aggregate_runs([full_metrics, full_metrics])

    async def _mock_runner(ds: BenchmarkDataset, run_idx: int):
        res = await ChatOnlyBaseline(
            _FakeReasoning(
                [
                    json.dumps(
                        {
                            "findings": [
                                {
                                    "vulnerability_type": "reentrancy",
                                    "file": "Vault.sol",
                                    "function": "withdraw",
                                }
                            ]
                        }
                    )
                    if run_idx < 2
                    else '{"findings": []}'
                ]
            )
        ).run_case(ds.cases[0], run_index=run_idx)
        return evaluate_baseline_results(
            baseline_name="chat_only",
            run_index=run_idx,
            ground_truth=ds.cases[0].ground_truth,
            results=[res],
        )

    agg_chat = await evaluate_repeated(
        system_name="chat_only",
        dataset=dataset,
        runner=_mock_runner,
        n_runs=3,
    )
    assert agg_chat.n_runs == 3
    assert agg_chat.f1.mean == pytest.approx(2 / 3)
    assert agg_chat.f1.std > 0.0

    # Also test compute_run_metrics directly + Markdown table rendering
    veriagent_runs = [
        compute_run_metrics(
            system_name="veriagent",
            run_index=i,
            ground_truth=case.ground_truth,
            predictions=[
                PredictedFinding(
                    prediction_id=f"p_{i}",
                    vulnerability_type=VulnerabilityType.REENTRANCY,
                    location=CodeLocation(file="Vault.sol", function="withdraw"),
                    verification_level=VerificationLevel.L3,
                    status=HypothesisStatus.CONFIRMED,
                )
            ],
            cost_usd=0.05,
            total_tokens=2000,
            duration_ms=900,
        )
        for i in range(3)
    ]
    agg_veri = aggregate_runs(veriagent_runs)
    table = format_comparison_markdown([agg_veri, agg_chat])
    assert "`veriagent`" in table
    assert "`chat_only`" in table
    assert "±" in table


@pytest.mark.asyncio
async def test_manual_tools_baseline_target_path_nested_location_and_recon_filtering(
    tmp_path: Path,
) -> None:
    """Verify target_path args, nested location/detector parsing, and VERIFY query skipping."""
    case = _make_sample_case(tmp_path)

    class _RealisticStaticHub:
        def __init__(self) -> None:
            self.called_tools: list[tuple[str, dict[str, Any]]] = []
            self._specs = [
                ToolSpec(
                    server="slither",
                    name="run_detectors",
                    full_name="slither.run_detectors",
                    description="Project-level Slither detectors",
                    input_schema={
                        "type": "object",
                        "properties": {"target_path": {"type": "string"}},
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[AuditPhase.RECON],
                        capability=ToolCapability.STATIC,
                        stage=2,
                    ),
                ),
                ToolSpec(
                    server="slither",
                    name="query_findings",
                    full_name="slither.query_findings",
                    description="Hypothesis-level Slither query (must be skipped)",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "target_path": {"type": "string"},
                            "file": {"type": "string"},
                        },
                        "required": ["target_path", "file"],
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[AuditPhase.VERIFY],
                        capability=ToolCapability.STATIC,
                        stage=2,
                    ),
                ),
                ToolSpec(
                    server="w3goaudit",
                    name="run_scan",
                    full_name="w3goaudit.run_scan",
                    description="Project-level W3GoAudit scan",
                    input_schema={
                        "type": "object",
                        "properties": {"target_path": {"type": "string"}},
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[AuditPhase.RECON],
                        capability=ToolCapability.STATIC,
                        stage=2,
                    ),
                ),
                ToolSpec(
                    server="w3goaudit",
                    name="query_findings",
                    full_name="w3goaudit.query_findings",
                    description="Hypothesis-level W3GoAudit query (must be skipped)",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "target_path": {"type": "string"},
                            "file": {"type": "string"},
                        },
                        "required": ["target_path", "file"],
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[AuditPhase.VERIFY],
                        capability=ToolCapability.STATIC,
                        stage=2,
                    ),
                ),
            ]

        async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
            if phase is None:
                return list(self._specs)
            return [s for s in self._specs if phase in s.meta.phases]

        async def get_tool(self, full_name: str) -> ToolSpec | None:
            return next((s for s in self._specs if s.full_name == full_name), None)

        async def initialize_server(self, server_name: str) -> str:
            return "1.0.0"

        async def read_resource(self, server_name: str, uri: str) -> str:
            return ""

        async def close_all(self) -> None:
            return None

        async def call_tool(
            self,
            full_name: str,
            arguments: dict[str, Any],
            *,
            hypothesis_id: str | None = None,
            workspace_epoch: int = 0,
            timeout_override_s: float | None = None,
        ) -> ExecutionResult:
            self.called_tools.append((full_name, dict(arguments)))
            if full_name == "slither.run_detectors":
                findings = [
                    {
                        "detector": "reentrancy-eth",
                        "impact": "High",
                        "location": {
                            "file": "src/Vault.sol",
                            "contract": "Vault",
                            "function": "withdraw",
                            "lines": [12, 18],
                        },
                    }
                ]
            else:
                findings = [
                    {
                        "detector": "MEDIUM-UNCHECKED-LOWLEVEL-CALL",
                        "title": "Unchecked low-level call return value",
                        "impact": "Medium",
                        "location": {
                            "file": "src/Vault.sol",
                            "contract": "Vault",
                            "function": "withdraw",
                            "lines": [19, 19],
                        },
                    }
                ]
            return ExecutionResult(
                execution_id=f"exec_{len(self.called_tools)}",
                step_id="stp_1",
                tool_name=full_name,
                status=ToolRunStatus.OK,
                output=ToolOutput(data={"status": "ok", "findings": findings}),
            )

    hub = _RealisticStaticHub()
    baseline = ManualToolsBaseline(hub)
    res = await baseline.run_case(case, run_index=0)

    assert [name for name, _ in hub.called_tools] == [
        "slither.run_detectors",
        "w3goaudit.run_scan",
    ]
    assert all(args == {"target_path": case.target_path} for _, args in hub.called_tools)
    assert len(res.predictions) == 2

    by_type = {p.vulnerability_type: p for p in res.predictions}
    assert VulnerabilityType.REENTRANCY in by_type
    assert VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL in by_type

    reent = by_type[VulnerabilityType.REENTRANCY]
    assert reent.location.file == "src/Vault.sol"
    assert reent.location.contract == "Vault"
    assert reent.location.function == "withdraw"
    assert reent.location.line_start == 12
    assert reent.location.line_end == 18

    unchecked = by_type[VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL]
    assert unchecked.location.file == "src/Vault.sol"
    assert unchecked.location.line_start == 19
    assert unchecked.location.line_end == 19
