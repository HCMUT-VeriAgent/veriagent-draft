"""Unit tests for dynamic Verification Matrix and CoverageGate (ADR D2, D4)."""

from pathlib import Path

from veriagent.core.coverage_gate import CoverageGate
from veriagent.memory.project_store import ProjectStore
from veriagent.schemas import (
    AuditPhase,
    CodeLocation,
    ToolCapability,
    ToolMeta,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VulnerabilityHypothesis,
    VulnerabilityType,
)


class _FakeCatalog:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self.specs = specs

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
        if phase is None:
            return list(self.specs)
        return [s for s in self.specs if phase in s.meta.phases]

    async def get_tool(self, full_name: str) -> ToolSpec | None:
        for s in self.specs:
            if s.full_name == full_name:
                return s
        return None


def _spec(
    server: str,
    name: str,
    *,
    phases: list[AuditPhase],
    capability: ToolCapability,
    stage: int,
    read_only: bool = True,
) -> ToolSpec:
    return ToolSpec(
        server=server,
        name=name,
        full_name=f"{server}.{name}",
        description=f"{server}.{name}",
        input_schema={"type": "object", "properties": {}},
        read_only_hint=read_only,
        destructive_hint=False,
        meta=ToolMeta(phases=phases, capability=capability, stage=stage, timeout_s=30.0),
    )


def _setup_store_with_hyp(tmp_path: Path) -> tuple[ProjectStore, str, VulnerabilityHypothesis]:
    store = ProjectStore(tmp_path / "store.sqlite")
    proj = store.get_or_create_project(tmp_path)
    hyp = store.save_hypothesis(
        proj.project_id,
        "AUD-1",
        VulnerabilityHypothesis(
            vulnerability_type=VulnerabilityType.REENTRANCY,
            target_location=CodeLocation(
                file="src/Vault.sol",
                contract="Vault",
                function="withdraw",
                line_start=10,
                line_end=25,
            ),
            trigger_condition="External call before state update",
        ),
    )
    return store, proj.project_id, hyp


async def test_coverage_gate_blocks_incomplete_and_irrelevant_runs(tmp_path: Path) -> None:
    specs = [
        _spec(
            "alpha",
            "inspect",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.STRUCTURE,
            stage=1,
        ),
        _spec(
            "beta", "scan", phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2
        ),
        _spec(
            "gamma",
            "exploit",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "delta", "chain", phases=[AuditPhase.VERIFY], capability=ToolCapability.ONCHAIN, stage=4
        ),
    ]
    store, project_id, hyp = _setup_store_with_hyp(tmp_path)
    with store:
        gate = CoverageGate(_FakeCatalog(specs), store, project_id, max_retries_for_failed=3)

        # Matrix sorted dynamically by stage
        matrix = await gate.build_verification_matrix()
        assert [t.full_name for t in matrix] == [
            "alpha.inspect",
            "beta.scan",
            "gamma.exploit",
            "delta.chain",
        ]

        # 0 runs -> blocked
        rep0 = await gate.check(hyp.hypothesis_id)
        assert rep0.complete is False
        assert rep0.missing_tools == ["alpha.inspect", "beta.scan", "gamma.exploit", "delta.chain"]

        # Irrelevant OK run (wrong function / disjoint lines) must NOT satisfy coverage
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="alpha",
                tool="inspect",
                args_hash="h1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(
                    file="src/Vault.sol", contract="Vault", function="deposit"
                ),
                status=ToolRunStatus.OK,
                summary="Checked deposit",
            ),
        )
        # Missing target_location on OK must also be rejected
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="beta",
                tool="scan",
                args_hash="h2",
                hypothesis_id=hyp.hypothesis_id,
                target_location=None,
                status=ToolRunStatus.OK,
                summary="No target",
            ),
        )
        rep1 = await gate.check(hyp.hypothesis_id)
        assert rep1.complete is False
        assert "alpha.inspect" in rep1.missing_tools
        assert "beta.scan" in rep1.missing_tools


async def test_coverage_gate_enforces_stage_order_not_applicable_and_retry_exhaustion(
    tmp_path: Path,
) -> None:
    specs = [
        _spec(
            "alpha",
            "inspect",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.STRUCTURE,
            stage=1,
        ),
        _spec(
            "beta", "scan", phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2
        ),
        _spec(
            "gamma",
            "exploit",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "delta", "chain", phases=[AuditPhase.VERIFY], capability=ToolCapability.ONCHAIN, stage=4
        ),
    ]
    store, project_id, hyp = _setup_store_with_hyp(tmp_path)
    with store:
        catalog = _FakeCatalog(specs)
        gate = CoverageGate(catalog, store, project_id, max_retries_for_failed=3)

        # Stage 3 blocked before stage 1/2
        ok, msg = await gate.check_stage_allowed(hyp.hypothesis_id, specs[2])
        assert ok is False
        assert "stage 1" in msg.lower()

        # Satisfy stage 1 (OK intersecting) & stage 2 (FAILED x1 is NOT enough; needs 3)
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="alpha",
                tool="inspect",
                args_hash="a1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(
                    file="src/Vault.sol", contract="Vault", function="withdraw"
                ),
                status=ToolRunStatus.OK,
            ),
        )
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="beta",
                tool="scan",
                args_hash="b1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=hyp.target_location,
                status=ToolRunStatus.FAILED,
                summary="attempt 1",
            ),
        )
        ok_after_1_fail, _ = await gate.check_stage_allowed(hyp.hypothesis_id, specs[2])
        assert ok_after_1_fail is False

        # Exhaust remaining 2 retries for beta.scan -> stage 3 unlocks
        for idx in (2, 3):
            store.save_tool_run(
                project_id,
                "AUD-1",
                ToolRun(
                    server="beta",
                    tool="scan",
                    args_hash=f"b{idx}",
                    hypothesis_id=hyp.hypothesis_id,
                    target_location=hyp.target_location,
                    status=ToolRunStatus.FAILED,
                    summary=f"attempt {idx}",
                ),
            )
        ok_after_retries, _ = await gate.check_stage_allowed(hyp.hypothesis_id, specs[2])
        assert ok_after_retries is True

        # Stage 4 blocked until stage 3 finishes
        ok_stage4, _ = await gate.check_stage_allowed(hyp.hypothesis_id, specs[3])
        assert ok_stage4 is False

        # Complete stage 3 (OK) and stage 4 (server-returned NOT_APPLICABLE) -> full coverage
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="gamma",
                tool="exploit",
                args_hash="g1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(file="src/Vault.sol", line_start=15, line_end=20),
                status=ToolRunStatus.OK,
            ),
        )
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="delta",
                tool="chain",
                args_hash="d1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=None,
                status=ToolRunStatus.NOT_APPLICABLE,
                not_applicable_reason="No target address configured",
            ),
        )

        complete_rep = await gate.check(hyp.hypothesis_id)
        assert complete_rep.complete is True
        assert complete_rep.missing_tools == []

        # Open-Closed check: dynamically adding a new tool updates matrix automatically
        specs.append(
            _spec(
                "omega", "fuzz", phases=[AuditPhase.VERIFY], capability=ToolCapability.FUZZ, stage=3
            )
        )
        rep_after_plugin = await gate.check(hyp.hypothesis_id)
        assert rep_after_plugin.complete is False
        assert rep_after_plugin.missing_tools == ["omega.fuzz"]


async def test_recon_phase_gate_requires_all_recon_tools(tmp_path: Path) -> None:
    specs = [
        _spec(
            "alpha", "map", phases=[AuditPhase.RECON], capability=ToolCapability.STRUCTURE, stage=1
        ),
        _spec(
            "beta", "detect", phases=[AuditPhase.RECON], capability=ToolCapability.STATIC, stage=2
        ),
    ]
    store, project_id, _ = _setup_store_with_hyp(tmp_path)
    with store:
        gate = CoverageGate(_FakeCatalog(specs), store, project_id)
        done, missing = await gate.check_recon_phase_complete("AUD-1")
        assert done is False
        assert missing == ["alpha.map", "beta.detect"]

        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(server="alpha", tool="map", args_hash="1", status=ToolRunStatus.OK),
        )
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="beta",
                tool="detect",
                args_hash="2",
                status=ToolRunStatus.NOT_APPLICABLE,
                not_applicable_reason="No applicable targets",
            ),
        )
        done2, missing2 = await gate.check_recon_phase_complete("AUD-1")
        assert done2 is True
        assert missing2 == []


async def test_coverage_gate_accepts_poc_tsol_and_l3_reproduction_completion(
    tmp_path: Path,
) -> None:
    from veriagent.schemas import Evidence, EvidenceType

    specs = [
        _spec(
            "alpha",
            "search",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.STRUCTURE,
            stage=1,
            read_only=True,
        ),
        _spec(
            "beta",
            "query",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.STATIC,
            stage=2,
            read_only=True,
        ),
        _spec(
            "gamma",
            "write_poc_file",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "gamma",
            "exec_poc",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "omega",
            "fuzz_inv",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.FUZZ,
            stage=3,
            read_only=False,
        ),
    ]
    store, project_id, hyp = _setup_store_with_hyp(tmp_path)
    with store:
        gate = CoverageGate(_FakeCatalog(specs), store, project_id)

        # Record a directory-level STRUCTURE run ('.') and PoC runs (.t.sol + None location)
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="alpha",
                tool="search",
                args_hash="s1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(file="."),
                status=ToolRunStatus.OK,
            ),
        )
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="gamma",
                tool="write_poc_file",
                args_hash="w1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=None,
                status=ToolRunStatus.OK,
            ),
        )
        poc_run = store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="gamma",
                tool="exec_poc",
                args_hash="e1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(
                    file=f"test/veriagent_poc/PoC_{hyp.hypothesis_id}.t.sol"
                ),
                status=ToolRunStatus.OK,
            ),
        )

        # Before verified L3 evidence exists: DYNAMIC PoC tools are satisfied,
        # but STATIC/STRUCTURE/FUZZ remain incomplete.
        rep_before = await gate.check(hyp.hypothesis_id)
        assert rep_before.complete is False
        assert "gamma.write_poc_file" not in rep_before.missing_tools
        assert "gamma.exec_poc" not in rep_before.missing_tools
        assert "omega.fuzz_inv" in rep_before.missing_tools

        # Failed PoC evidence must NOT satisfy L3 completion
        store.save_evidence(
            project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="gamma.exec_poc",
                run_id=poc_run.run_id,
                location=CodeLocation(file=f"test/veriagent_poc/PoC_{hyp.hypothesis_id}.t.sol"),
                content={"passed": False, "poc_lint_passed": True},
            ),
            hypothesis_ids=[hyp.hypothesis_id],
        )
        rep_failed_poc = await gate.check(hyp.hypothesis_id)
        assert rep_failed_poc.complete is False

        # Passing PoC with poc_lint_passed=True completes CoverageGate cleanly
        store.save_evidence(
            project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="gamma.exec_poc",
                run_id=poc_run.run_id,
                location=CodeLocation(file=f"test/veriagent_poc/PoC_{hyp.hypothesis_id}.t.sol"),
                content={"passed": True, "poc_lint_passed": True},
            ),
            hypothesis_ids=[hyp.hypothesis_id],
        )
        rep_complete = await gate.check(hyp.hypothesis_id)
        assert rep_complete.complete is True
        assert rep_complete.missing_tools == []


async def test_coverage_gate_completes_on_verified_guard_proof_without_fuzz_or_separate_write(
    tmp_path: Path,
) -> None:
    from veriagent.core.verdict_engine import VerdictEngine
    from veriagent.schemas import Evidence, EvidenceType, HypothesisStatus

    specs = [
        _spec(
            "alpha",
            "search",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.STRUCTURE,
            stage=1,
            read_only=True,
        ),
        _spec(
            "gamma",
            "write_poc_file",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "gamma",
            "exec_poc",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
        _spec(
            "omega",
            "fuzz_inv",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.FUZZ,
            stage=3,
            read_only=False,
        ),
    ]
    store, project_id, hyp = _setup_store_with_hyp(tmp_path)
    with store:
        gate = CoverageGate(_FakeCatalog(specs), store, project_id)
        poc_run = store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="gamma",
                tool="exec_poc",
                args_hash="g1",
                hypothesis_id=hyp.hypothesis_id,
                target_location=CodeLocation(
                    file=f"test/veriagent_poc/PoC_{hyp.hypothesis_id}.t.sol"
                ),
                status=ToolRunStatus.OK,
            ),
        )
        ev = store.save_evidence(
            project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="gamma.exec_poc",
                run_id=poc_run.run_id,
                location=CodeLocation(file=f"test/veriagent_poc/PoC_{hyp.hypothesis_id}.t.sol"),
                content={
                    "passed": True,
                    "poc_lint_passed": True,
                    "exploit_reproduced": False,
                    "is_defensive_test": True,
                    "guard_proved": True,
                    "reverted_at_guard": "test_GuardBlocksCaller()",
                },
            ),
            hypothesis_ids=[hyp.hypothesis_id],
        )

        rep = await gate.check(hyp.hypothesis_id)
        assert rep.complete is True
        assert rep.missing_tools == []

        verdict = VerdictEngine().evaluate(hyp, rep, [poc_run], [ev])
        assert verdict.status == HypothesisStatus.REJECTED
        assert verdict.verification_level is None


async def test_stage_order_not_bypassed_by_non_static_runs_only(tmp_path: Path) -> None:
    specs = [
        _spec(
            "alpha",
            "inspect",
            phases=[AuditPhase.SCOPING, AuditPhase.VERIFY],
            capability=ToolCapability.STRUCTURE,
            stage=1,
        ),
        _spec(
            "beta",
            "scan",
            phases=[AuditPhase.RECON],
            capability=ToolCapability.STATIC,
            stage=2,
        ),
        _spec(
            "gamma",
            "exec_poc",
            phases=[AuditPhase.VERIFY],
            capability=ToolCapability.DYNAMIC,
            stage=3,
            read_only=False,
        ),
    ]
    store, project_id, hyp = _setup_store_with_hyp(tmp_path)
    with store:
        gate = CoverageGate(_FakeCatalog(specs), store, project_id)
        # 3 arbitrary non-static runs must NOT bypass Stage 1 before Stage 3
        for idx in range(3):
            store.save_tool_run(
                project_id,
                "AUD-1",
                ToolRun(
                    server="alpha",
                    tool="inspect",
                    args_hash=f"r{idx}",
                    hypothesis_id=None,
                    status=ToolRunStatus.OK,
                ),
            )
        # Project-level alpha.inspect satisfies STRUCTURE; test with a stage-1 tool that hasn't run
        specs.append(
            _spec(
                "alpha",
                "trace_deep",
                phases=[AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            )
        )
        ok_before_static, _ = await gate.check_stage_allowed(hyp.hypothesis_id, specs[2])
        assert ok_before_static is False

        # Once RECON STATIC completes at project level, stage 3 unlocks cleanly
        store.save_tool_run(
            project_id,
            "AUD-1",
            ToolRun(
                server="beta",
                tool="scan",
                args_hash="s1",
                hypothesis_id=None,
                status=ToolRunStatus.OK,
            ),
        )
        ok_after_static, _ = await gate.check_stage_allowed(hyp.hypothesis_id, specs[2])
        assert ok_after_static is True
