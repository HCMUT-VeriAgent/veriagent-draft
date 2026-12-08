"""Unit tests for ContextManager, L0-L5 prompt assembly, and token budget compression."""

from pathlib import Path

from veriagent.core.context_manager import (
    CORE_META_TOOLS,
    DEFAULT_CONTEXT_TOKEN_BUDGET,
    MAX_RECOMMENDED_TOKEN_BUDGET,
    MIN_RECOMMENDED_TOKEN_BUDGET,
    ContextManager,
)
from veriagent.memory.project_store import ProjectStore
from veriagent.schemas import (
    AuditFinding,
    AuditPhase,
    CodeLocation,
    ContextRequest,
    ContextUpdateRequest,
    ContractContext,
    Evidence,
    EvidenceType,
    ExecutionResult,
    HypothesisStatus,
    Impact,
    Likelihood,
    ToolCapability,
    ToolMeta,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VerificationLevel,
    VulnerabilityHypothesis,
    VulnerabilityType,
)


class _FakeCatalog:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self._specs = specs

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
        if phase is None:
            return list(self._specs)
        return [s for s in self._specs if phase in s.meta.phases]

    async def get_tool(self, full_name: str) -> ToolSpec | None:
        return next((s for s in self._specs if s.full_name == full_name), None)


def _sample_tools() -> list[ToolSpec]:
    return [
        ToolSpec(
            server="alpha",
            name="inspect",
            full_name="alpha.inspect",
            description="Inspect structure",
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"file_path": {"type": "string"}},
                "required": ["file_path"],
            },
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STRUCTURE, stage=1),
        ),
        ToolSpec(
            server="beta",
            name="static_query",
            full_name="beta.static_query",
            description="Static tool advertised for VERIFY (must be excluded by ContextManager)",
            input_schema={"type": "object", "properties": {"file_path": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="gamma",
            name="verify",
            full_name="gamma.verify",
            description="Dynamic verifier",
            input_schema={"type": "object", "properties": {"match_path": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.DYNAMIC, stage=3),
        ),
    ]


async def test_prompt_layers_l0_to_l5_and_dynamic_l4_tools(tmp_path: Path) -> None:
    assert (
        MIN_RECOMMENDED_TOKEN_BUDGET <= DEFAULT_CONTEXT_TOKEN_BUDGET <= MAX_RECOMMENDED_TOKEN_BUDGET
    )

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        hyp = store.save_hypothesis(
            proj.project_id,
            "AUD-1",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.REENTRANCY,
                target_location=CodeLocation(
                    file="src/Vault.sol", contract="Vault", function="withdraw"
                ),
                trigger_condition="Callback re-enters withdraw()",
            ),
        )
        ev = store.save_evidence(
            proj.project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="gamma.verify",
                run_id="RUN-1",
                location=hyp.target_location,
                content={"passed": True, "poc_lint_passed": True},
            ),
            hypothesis_ids=[hyp.hypothesis_id],
        )
        store.update_hypothesis_status(hyp.hypothesis_id, HypothesisStatus.IN_PROGRESS)
        store.update_hypothesis_status(
            hyp.hypothesis_id,
            HypothesisStatus.CONFIRMED,
            verification_level=VerificationLevel.L3,
        )
        store.save_finding(
            proj.project_id,
            "AUD-1",
            AuditFinding(
                hypothesis_id=hyp.hypothesis_id,
                title="Prior Reentrancy Finding",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                impact=Impact.HIGH,
                likelihood=Likelihood.HIGH,
                verification_level=VerificationLevel.L3,
                status=HypothesisStatus.CONFIRMED,
                location=hyp.target_location,
                description="Drains Vault",
                evidence_ids=[ev.evidence_id],
                recommendation="Add ReentrancyGuard",
            ),
        )

        # Open new hypothesis for session 2
        store.save_hypothesis(
            proj.project_id,
            "AUD-2",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
                target_location=CodeLocation(file="src/Admin.sol", function="setFee"),
                trigger_condition="Missing auth check",
            ),
        )

        cm = ContextManager(_FakeCatalog(_sample_tools()), store, proj.project_id)
        assembled = await cm.build_prompt_layers(
            ContextRequest(audit_id="AUD-2", current_phase=AuditPhase.VERIFY),
            execution_feedback="Previous check succeeded",
            user_instruction="/verify focus Admin.sol",
        )

        # L0-L3 static system prompt loaded
        assert "Prompt-Injection Firewall" in assembled.static_system_prompt
        assert "5-Phase Audit Methodology" in assembled.static_system_prompt
        assert "Vulnerability Checklist" in assembled.static_system_prompt
        assert "Mandatory PoC Honesty Rules" in assembled.static_system_prompt

        # L4 dynamic tools: only non-STATIC VERIFY MCP tools + strictly the 2 core meta-tools
        tool_names = [t["name"] for t in assembled.tools]
        expected_meta = [m["name"] for m in CORE_META_TOOLS]
        assert tool_names == ["gamma.verify", *expected_meta]
        assert "alpha.inspect" not in tool_names
        assert "beta.static_query" not in tool_names

        # L5 includes prior findings summary from ProjectStore + feedback + user instruction
        assert "Prior Reentrancy Finding" in assembled.dynamic_context_message
        assert "Previous check succeeded" in assembled.dynamic_context_message
        assert "/verify focus Admin.sol" in assembled.dynamic_context_message

        # History retains output_data for last 5 entries AND earlier entries containing findings
        for i in range(7):
            data: dict[str, object] = (
                {"findings": [{"detector": "reentrancy-eth", "line": 15}]}
                if i == 0
                else {"content": f"chunk_{i}"}
            )
            await cm.update_context(
                ContextUpdateRequest(
                    audit_id="AUD-2",
                    step_id=f"STP-{i}",
                    execution_result=ExecutionResult(
                        execution_id=f"EXE-{i}",
                        step_id=f"STP-{i}",
                        tool_name=f"alpha.tool_{i}",
                        status=ToolRunStatus.OK,
                        tool_run=ToolRun(
                            server="alpha",
                            tool=f"tool_{i}",
                            args_hash=f"h{i}",
                            status=ToolRunStatus.OK,
                            summary=f"step {i}",
                        ),
                        output=None,
                    ),
                )
            )
            cm._history["AUD-2"][-1]["output_data"] = data

        ctx = await cm.get_context(
            ContextRequest(audit_id="AUD-2", current_phase=AuditPhase.HYPOTHESIS)
        )
        assert len(ctx.execution_history) == 7
        # Entry 0 kept output_data because it has findings
        assert "output_data" in ctx.execution_history[0]
        assert (
            ctx.execution_history[0]["output_data"]["findings"][0]["detector"] == "reentrancy-eth"
        )
        # Entry 1 (older than last 5, no findings) was compacted
        assert "output_data" not in ctx.execution_history[1]
        # Entries 2..6 (last 5) all keep output_data
        for idx in range(2, 7):
            assert "output_data" in ctx.execution_history[idx]


async def test_token_budget_compression_and_update_context(tmp_path: Path) -> None:
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        big_snippets = {
            f"src/File{i}.sol:1-200": ("uint256 x = 1; // " + "A" * 400) for i in range(15)
        }
        contract_ctx = ContractContext(project_root=str(tmp_path), code_snippets=big_snippets)

        cm = ContextManager(
            _FakeCatalog(_sample_tools()),
            store,
            proj.project_id,
            max_context_tokens=1200,
            contract_context=contract_ctx,
        )

        # Record 6 oversized execution updates + a new hypothesis
        for i in range(6):
            new_hyps = (
                [
                    VulnerabilityHypothesis(
                        vulnerability_type=VulnerabilityType.LOGIC_ERROR,
                        target_location=CodeLocation(file="src/Core.sol", function="exec"),
                        trigger_condition="Unchecked state",
                    )
                ]
                if i == 0
                else []
            )
            res = ExecutionResult(
                execution_id=f"EXE-{i}",
                step_id=f"STP-{i}",
                tool_name="gamma.verify",
                status=ToolRunStatus.OK,
                tool_run=ToolRun(
                    server="gamma",
                    tool="verify",
                    args_hash=f"h{i}",
                    status=ToolRunStatus.OK,
                    summary="X" * 350,
                ),
            )
            upd = await cm.update_context(
                ContextUpdateRequest(
                    audit_id="AUD-BUDGET",
                    step_id=f"STP-{i}",
                    execution_result=res,
                    new_hypotheses=new_hyps,
                )
            )
            assert upd.success is True

        ctx = await cm.get_context(
            ContextRequest(audit_id="AUD-BUDGET", current_phase=AuditPhase.VERIFY)
        )
        assert ctx.estimated_tokens <= 1200
        # Active hypothesis persisted by update_context is preserved even after compression
        assert len(ctx.active_hypotheses) == 1


async def test_phase_transition_compaction_strips_bulky_outputs_and_keeps_findings(
    tmp_path: Path,
) -> None:
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        cm = ContextManager(_FakeCatalog(_sample_tools()), store, proj.project_id)

        # Record a bulky file-read entry and a static-findings entry during RECON
        await cm.update_context(
            ContextUpdateRequest(
                audit_id="AUD-COMPACT",
                step_id="STP-1",
                execution_result=ExecutionResult(
                    execution_id="EXE-1",
                    step_id="STP-1",
                    tool_name="alpha.inspect",
                    status=ToolRunStatus.OK,
                    tool_run=ToolRun(
                        server="alpha",
                        tool="inspect",
                        args_hash="h1",
                        status=ToolRunStatus.OK,
                        summary="Read large file",
                    ),
                    output=None,
                ),
            )
        )
        cm._history["AUD-COMPACT"][-1]["output_data"] = {
            "file": "src/WellUpgradeable.sol",
            "content": "contract WellUpgradeable { " + "X" * 10_000 + " }",
            "stdout": "verbose compiler log " * 300,
            "findings": [{"detector": "unprotected-upgrade", "line": 42}],
            "resource_uri": "veriagent://runs/RUN-1/out.json",
        }

        compacted = cm.compact_history_on_phase_transition(
            "AUD-COMPACT",
            previous_phase=AuditPhase.RECON,
            new_phase=AuditPhase.HYPOTHESIS,
        )
        assert compacted == 1

        ctx = await cm.get_context(
            ContextRequest(audit_id="AUD-COMPACT", current_phase=AuditPhase.HYPOTHESIS)
        )
        out_data = ctx.execution_history[0]["output_data"]
        assert "content" not in out_data
        assert "stdout" not in out_data
        assert out_data["file"] == "src/WellUpgradeable.sol"
        assert out_data["findings"][0]["detector"] == "unprotected-upgrade"
        assert out_data["resource_uri"] == "veriagent://runs/RUN-1/out.json"


async def test_contract_context_ingested_automatically_and_findings_capped_by_scope(
    tmp_path: Path,
) -> None:
    from veriagent.schemas import ToolOutput

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        cm = ContextManager(_FakeCatalog(_sample_tools()), store, proj.project_id)

        # Ingest project listing, AST, inheritance edges, call edges, and 25 findings
        updates = [
            {"project_root": str(tmp_path), "pragmas": ["^0.8.20"]},
            {
                "ast": {
                    "file": "WellUpgradeable.sol",
                    "contracts": [
                        {
                            "name": "WellUpgradeable",
                            "inherits": ["UUPSUpgradeable"],
                            "functions": [
                                {"name": "upgradeTo", "qualifiers": "external"},
                            ],
                        }
                    ],
                }
            },
            {
                "call_edges": [
                    {"caller": "WellUpgradeable.upgradeTo", "callee": "_authorizeUpgrade"}
                ]
            },
            {
                "findings": [
                    {
                        "detector": f"det-{i}",
                        "location": {
                            "file": ("src/WellUpgradeable.sol" if i == 24 else f"src/Other{i}.sol"),
                        },
                    }
                    for i in range(25)
                ]
            },
        ]
        for idx, payload in enumerate(updates):
            await cm.update_context(
                ContextUpdateRequest(
                    audit_id="AUD-INGEST",
                    step_id=f"STP-{idx}",
                    execution_result=ExecutionResult(
                        execution_id=f"EXE-{idx}",
                        step_id=f"STP-{idx}",
                        tool_name=f"alpha.step_{idx}",
                        status=ToolRunStatus.OK,
                        tool_run=ToolRun(
                            server="alpha",
                            tool=f"step_{idx}",
                            args_hash=f"h{idx}",
                            status=ToolRunStatus.OK,
                            summary="ok",
                        ),
                        output=ToolOutput(data=payload),
                    ),
                )
            )

        ctx = await cm.get_context(
            ContextRequest(
                audit_id="AUD-INGEST",
                current_phase=AuditPhase.HYPOTHESIS,
                focus_targets=["src/WellUpgradeable.sol"],
            )
        )
        assert ctx.contract_context is not None
        assert ctx.contract_context.solidity_version == "^0.8.20"
        assert ctx.contract_context.contracts[0].name == "WellUpgradeable"
        assert "WellUpgradeable.upgradeTo" in ctx.contract_context.entry_points
        assert ctx.contract_context.external_calls[0]["callee"] == "_authorizeUpgrade"

        findings_entry = ctx.execution_history[-1]["output_data"]
        assert len(findings_entry["findings"]) == 20
        assert findings_entry["findings_truncated"] is True
        assert findings_entry["findings"][0]["location"]["file"] == "src/WellUpgradeable.sol"
