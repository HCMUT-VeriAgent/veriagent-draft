"""Unit tests for SQLite ProjectStore (ADR D6, D7, D11)."""

import json
from pathlib import Path

import pytest
from veriagent.memory import ProjectStore
from veriagent.schemas import (
    AuditFinding,
    CodeLocation,
    Evidence,
    EvidenceType,
    HypothesisStatus,
    Impact,
    Likelihood,
    ToolRun,
    ToolRunStatus,
    VerificationLevel,
    VulnerabilityHypothesis,
    VulnerabilityType,
    is_valid_prefixed_id,
    new_audit_id,
)


def _create_sample_project(workspace: Path) -> None:
    src = workspace / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Vault { function withdraw() external {} }\n",
        encoding="utf-8",
    )
    (src / "Token.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Token { function transfer() external {} }\n",
        encoding="utf-8",
    )


def test_schema_creates_all_7_required_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "memory" / "project_store.sqlite"
    with ProjectStore(db_path) as store:
        tables = set(store.list_tables())
        assert tables == {
            "projects",
            "files",
            "hypotheses",
            "findings",
            "evidence",
            "tool_runs",
            "hypothesis_evidence",
        }


def test_cross_session_file_change_marks_only_affected_hypotheses_stale(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    _create_sample_project(workspace)
    db_path = tmp_path / "memory" / "project_store.sqlite"

    # ---------------- Session 1 ----------------
    audit_1 = new_audit_id()
    with ProjectStore(db_path) as store:
        project = store.get_or_create_project(workspace)
        assert is_valid_prefixed_id(project.project_id, "PRJ")

        sync_1 = store.sync_project_files(project.project_id, workspace)
        assert sync_1.added == ["src/Token.sol", "src/Vault.sol"]
        assert sync_1.modified == []

        hyp_vault = VulnerabilityHypothesis(
            vulnerability_type=VulnerabilityType.REENTRANCY,
            target_location=CodeLocation(
                file="src/Vault.sol", contract="Vault", function="withdraw"
            ),
            trigger_condition="Callback re-enters withdraw()",
        )
        hyp_token = VulnerabilityHypothesis(
            vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
            target_location=CodeLocation(
                file="src/Token.sol", contract="Token", function="transfer"
            ),
            trigger_condition="Missing auth check on privileged transfer",
        )
        assert is_valid_prefixed_id(hyp_vault.hypothesis_id, "HYP")
        assert is_valid_prefixed_id(hyp_token.hypothesis_id, "HYP")

        store.save_hypothesis(project.project_id, audit_1, hyp_vault)
        store.save_hypothesis(project.project_id, audit_1, hyp_token)

        # Save ToolRuns + Evidence + transition both to CONFIRMED + Findings
        run_v = store.save_tool_run(
            project.project_id,
            audit_1,
            ToolRun(
                server="foundry",
                tool="run_test",
                tool_version="forge 1.10.1",
                args_hash="hash_v",
                workspace_epoch=0,
                hypothesis_id=hyp_vault.hypothesis_id,
                status=ToolRunStatus.OK,
                summary="Reentrancy reproduced",
            ),
        )
        run_t = store.save_tool_run(
            project.project_id,
            audit_1,
            ToolRun(
                server="foundry",
                tool="run_test",
                tool_version="forge 1.10.1",
                args_hash="hash_t",
                workspace_epoch=0,
                hypothesis_id=hyp_token.hypothesis_id,
                status=ToolRunStatus.OK,
                summary="Access control reproduced",
            ),
        )
        ev_v = store.save_evidence(
            project.project_id,
            audit_1,
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="foundry.run_test",
                run_id=run_v.run_id,
                location=hyp_vault.target_location,
                content={"passed": True},
            ),
            hypothesis_ids=[hyp_vault.hypothesis_id],
        )
        ev_t = store.save_evidence(
            project.project_id,
            audit_1,
            Evidence(
                evidence_type=EvidenceType.POC_TEST,
                source_tool="foundry.run_test",
                run_id=run_t.run_id,
                location=hyp_token.target_location,
                content={"passed": True},
            ),
            hypothesis_ids=[hyp_token.hypothesis_id],
        )

        store.update_hypothesis_status(hyp_vault.hypothesis_id, HypothesisStatus.IN_PROGRESS)
        store.update_hypothesis_status(
            hyp_vault.hypothesis_id,
            HypothesisStatus.CONFIRMED,
            verification_level=VerificationLevel.L3,
        )
        store.update_hypothesis_status(hyp_token.hypothesis_id, HypothesisStatus.IN_PROGRESS)
        store.update_hypothesis_status(
            hyp_token.hypothesis_id,
            HypothesisStatus.CONFIRMED,
            verification_level=VerificationLevel.L3,
        )

        store.save_finding(
            project.project_id,
            audit_1,
            AuditFinding(
                hypothesis_id=hyp_vault.hypothesis_id,
                title="Reentrancy in Vault",
                vulnerability_type=VulnerabilityType.REENTRANCY,
                impact=Impact.HIGH,
                likelihood=Likelihood.HIGH,
                verification_level=VerificationLevel.L3,
                status=HypothesisStatus.CONFIRMED,
                location=hyp_vault.target_location,
                description="Vault drains on callback",
                evidence_ids=[ev_v.evidence_id],
                recommendation="Use ReentrancyGuard",
            ),
        )
        store.save_finding(
            project.project_id,
            audit_1,
            AuditFinding(
                hypothesis_id=hyp_token.hypothesis_id,
                title="Missing auth in Token",
                vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
                impact=Impact.HIGH,
                likelihood=Likelihood.MEDIUM,
                verification_level=VerificationLevel.L3,
                status=HypothesisStatus.CONFIRMED,
                location=hyp_token.target_location,
                description="Unprotected transfer",
                evidence_ids=[ev_t.evidence_id],
                recommendation="Add onlyOwner",
            ),
        )

    # ---------------- Modify ONLY src/Vault.sol between sessions ----------------
    (workspace / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Vault { bool locked; function withdraw() external { locked = true; } }\n",
        encoding="utf-8",
    )

    # ---------------- Session 2 ----------------
    with ProjectStore(db_path) as store:
        project_2 = store.get_or_create_project(workspace)
        assert project_2.project_id == project.project_id

        sync_2 = store.sync_project_files(project_2.project_id, workspace)
        assert sync_2.modified == ["src/Vault.sol"]
        assert sync_2.unchanged == ["src/Token.sol"]
        assert sync_2.stale_hypothesis_ids == [hyp_vault.hypothesis_id]
        assert sync_2.preserved_hypothesis_ids == [hyp_token.hypothesis_id]

        reloaded_vault = store.get_hypothesis(hyp_vault.hypothesis_id)
        reloaded_token = store.get_hypothesis(hyp_token.hypothesis_id)
        assert reloaded_vault is not None and reloaded_vault.status == HypothesisStatus.STALE
        assert reloaded_token is not None and reloaded_token.status == HypothesisStatus.CONFIRMED

        # Only STALE/OPEN hypotheses require re-running Coverage Gate
        pending = store.get_hypotheses_requiring_verification(project_2.project_id)
        assert [h.hypothesis_id for h in pending] == [hyp_vault.hypothesis_id]

        # Prior findings summary for prompt layer L5 exposes both preserved and stale context
        summary = store.get_prior_findings_summary(project_2.project_id)
        by_hyp = {row["hypothesis_id"]: row for row in summary}
        assert by_hyp[hyp_vault.hypothesis_id]["hypothesis_status"] == "STALE"
        assert by_hyp[hyp_token.hypothesis_id]["hypothesis_status"] == "CONFIRMED"


def test_dependency_graph_propagates_stale_to_downstream_files(tmp_path: Path) -> None:
    workspace = tmp_path / "dep_repo"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "Base.sol").write_text("contract Base { uint x = 1; }", encoding="utf-8")
    (workspace / "src" / "Derived.sol").write_text("contract Derived is Base {}", encoding="utf-8")

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(workspace)
        store.sync_project_files(proj.project_id, workspace)
        hyp = store.save_hypothesis(
            proj.project_id,
            "AUD-1",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.LOGIC_ERROR,
                target_location=CodeLocation(file="src/Derived.sol", contract="Derived"),
                trigger_condition="Inherits flawed Base logic",
            ),
        )
        store.update_hypothesis_status(hyp.hypothesis_id, HypothesisStatus.IN_PROGRESS)
        store.update_hypothesis_status(hyp.hypothesis_id, HypothesisStatus.CONFIRMED)

        # Modify Base.sol -> Derived.sol is affected via dependency_graph
        (workspace / "src" / "Base.sol").write_text(
            "contract Base { uint x = 2; }", encoding="utf-8"
        )
        report = store.sync_project_files(
            proj.project_id,
            workspace,
            dependency_graph={"src/Base.sol": ["src/Derived.sol"]},
        )
        assert report.modified == ["src/Base.sol"]
        assert "src/Derived.sol" in report.affected_files
        assert report.stale_hypothesis_ids == [hyp.hypothesis_id]


def test_many_to_many_hypothesis_evidence_and_invalid_transition_guard(tmp_path: Path) -> None:
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        h1 = store.save_hypothesis(
            proj.project_id,
            "AUD-1",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.REENTRANCY,
                target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                trigger_condition="t1",
            ),
        )
        h2 = store.save_hypothesis(
            proj.project_id,
            "AUD-1",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
                target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                trigger_condition="t2",
            ),
        )
        # Single static evidence linked to BOTH h1 and h2 (N-to-N)
        ev_shared = store.save_evidence(
            proj.project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.STATIC_ALERT,
                source_tool="slither.run_detectors",
                run_id="RUN-1",
                location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                content={"detector": "reentrancy-eth"},
            ),
            hypothesis_ids=[h1.hypothesis_id, h2.hypothesis_id],
        )
        ev_extra = store.save_evidence(
            proj.project_id,
            "AUD-1",
            Evidence(
                evidence_type=EvidenceType.CODE_TRACE,
                source_tool="slither.get_call_graph",
                run_id="RUN-2",
                location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                content={"path": ["withdraw", "call"]},
            ),
            hypothesis_ids=[h1.hypothesis_id],
        )

        assert {e.evidence_id for e in store.list_evidence_for_hypothesis(h1.hypothesis_id)} == {
            ev_shared.evidence_id,
            ev_extra.evidence_id,
        }
        assert [e.evidence_id for e in store.list_evidence_for_hypothesis(h2.hypothesis_id)] == [
            ev_shared.evidence_id
        ]

        # Enforce HypothesisStatus transition rules in SQLite updates
        store.update_hypothesis_status(h2.hypothesis_id, HypothesisStatus.IN_PROGRESS)
        store.update_hypothesis_status(h2.hypothesis_id, HypothesisStatus.REJECTED)
        with pytest.raises(ValueError, match="Invalid hypothesis transition"):
            store.update_hypothesis_status(h2.hypothesis_id, HypothesisStatus.CONFIRMED)


def test_epoch_cache_stuck_detection_and_atomic_json_snapshot(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    _create_sample_project(workspace)
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(workspace)
        store.sync_project_files(proj.project_id, workspace)
        audit_id = new_audit_id()

        # Epoch 0: cache miss -> save -> cache hit
        assert store.lookup_cache(proj.project_id, audit_id, "slither.get_ast", "hash1", 0) is None
        store.save_tool_run(
            proj.project_id,
            audit_id,
            ToolRun(
                server="slither",
                tool="get_ast",
                tool_version="0.1.0",
                args_hash="hash1",
                workspace_epoch=0,
                status=ToolRunStatus.OK,
                summary="AST ok",
            ),
            output_data={"contracts": ["Vault"]},
        )
        cached = store.lookup_cache(proj.project_id, audit_id, "slither.get_ast", "hash1", 0)
        assert cached is not None
        assert cached.output_data == {"contracts": ["Vault"]}

        # Workspace write increments epoch to 1 -> cache must miss
        assert store.lookup_cache(proj.project_id, audit_id, "slither.get_ast", "hash1", 1) is None

        # Duplicate call in same epoch triggers stuck count >= 2
        store.save_tool_run(
            proj.project_id,
            audit_id,
            ToolRun(
                server="slither",
                tool="get_ast",
                tool_version="0.1.0",
                args_hash="hash1",
                workspace_epoch=0,
                status=ToolRunStatus.OK,
                summary="Duplicate call",
            ),
            output_data={"contracts": ["Vault"]},
        )
        assert (
            store.count_duplicate_calls(proj.project_id, audit_id, "slither.get_ast", "hash1", 0)
            == 2
        )

        # Atomic JSON snapshot leaves no leftover .tmp files
        snap_dir = tmp_path / "snapshots"
        snap_path = store.write_session_snapshot(
            proj.project_id,
            audit_id,
            snap_dir / f"{audit_id}.json",
            extra_metadata={"model": "test-model"},
        )
        assert snap_path.is_file()
        assert list(snap_dir.glob("*.tmp")) == []
        loaded = json.loads(snap_path.read_text(encoding="utf-8"))
        assert loaded["audit_id"] == audit_id
        assert set(loaded["files"].keys()) == {"src/Token.sol", "src/Vault.sol"}
        assert len(loaded["tool_runs"]) == 2
        assert loaded["metadata"]["model"] == "test-model"
