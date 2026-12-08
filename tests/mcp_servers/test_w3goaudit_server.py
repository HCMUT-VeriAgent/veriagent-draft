"""Unit and stdio MCP integration tests for W3GoAudit MCP server (ADR D1, D2, D3, D9)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from veriagent.core.agent_loop import extract_evidence_from_result
from veriagent.core.mcp_hub import McpClientHub
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.mcp_servers import w3goaudit_server
from veriagent.schemas import (
    AuditPhase,
    CodeLocation,
    CoverageItem,
    CoverageReport,
    ExecutionResult,
    HypothesisStatus,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VerificationLevel,
    VulnerabilityHypothesis,
    VulnerabilityType,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

SAMPLE_VERBOSE_STDOUT = (
    "Executing template: Delegatecall to user-controlled address "
    "(ID: CRITICAL-DELEGATECALL-USER-INPUT, Scope: all)\n"
    "Template CRITICAL-DELEGATECALL-USER-INPUT completed: Found 1 findings\n"
    "Executing template: Potential reentrancy: state variable modification "
    "(ID: HIGH-REENTRANCY-PATTERN, Scope: all)\n"
    "Template HIGH-REENTRANCY-PATTERN completed: Found 1 findings\n"
    "Executing template: Unchecked low-level call return value "
    "(ID: MEDIUM-UNCHECKED-LOWLEVEL-CALL, Scope: all)\n"
    "Template MEDIUM-UNCHECKED-LOWLEVEL-CALL completed: Found 1 findings\n"
    "\n"
    "── Main Contracts ──────────────────────────────────────────────\n"
    "\n"
    "   WellUpgradeable\n"
    "     Source: src\\WellUpgradeable.sol\n"
    "     Version: ^0.8.20\n"
    "     Entry Points: 23\n"
    "   SimpleDAO\n"
    "     Source: src\\SimpleDAO.sol\n"
    "     Version: ^0.8.20\n"
    "     Entry Points: 3\n"
    "\n"
    "── Findings ────────────────────────────────────────────────────\n"
    "\n"
    "  CRITICAL (1 findings)\n"
    "  ────────────────────────────────────────────────────────\n"
    "  1. Delegatecall to user-controlled address\n"
    "     Location: lib\\oz\\AddressUpgradeable.sol:171 in functionDelegateCall()\n"
    "     ↳ via WellUpgradeable.upgradeToAndCall() ⇒ ERC1967._upgradeToAndCall() "
    "⇒ AddressUpgradeable.functionDelegateCall()\n"
    "     ↳ fix-here: WellUpgradeable.upgradeToAndCall\n"
    "     Confidence: MEDIUM\n"
    "     Details: A delegatecall is executed with a target address controlled by the caller.\n"
    "     This allows arbitrary code execution in proxy storage context.\n"
    "\n"
    "  HIGH (1 findings)\n"
    "  ────────────────────────────────────────────────────────\n"
    "  1. Potential reentrancy: state variable modification\n"
    "     Location: src\\SimpleDAO.sol:19 in withdraw()\n"
    "     Confidence: LOW\n"
    "     Details: Detects functions where external calls occur before state variable updates.\n"
    "\n"
    "  MEDIUM (1 findings)\n"
    "  ────────────────────────────────────────────────────────\n"
    "  1. Unchecked low-level call return value\n"
    "     Location: src\\SimpleDAO.sol:18 in withdraw()\n"
    "     Confidence: MEDIUM\n"
    "     Details: Return value of low-level call is ignored.\n"
    "\n"
    "  ════════════════════════════════════════════════════════\n"
    "  Scan Complete. Total Issues: 3\n"
)

SAMPLE_DB_JSON: dict[str, Any] = {
    "contracts": {
        "src/Vault.sol#Vault": {
            "name": "Vault",
            "sourceFile": "src/Vault.sol",
            "functions": [
                {"name": "withdraw", "visibility": "external"},
                {"name": "adminSweep", "visibility": "external"},
                {"name": "_internalTransfer", "visibility": "internal"},
                {"name": "_deadHelper", "visibility": "private"},
            ],
        }
    },
    "callGraph": {
        "edges": [
            {
                "from": "src/Vault.sol#Vault.withdraw(uint256)",
                "to": "src/Vault.sol#Vault._internalTransfer(address,uint256)",
            }
        ]
    },
    "workflows": {
        "roots": [
            {
                "id": "src/Vault.sol#Vault@root:src/Vault.sol#Vault.withdraw(uint256)",
                "functionId": "src/Vault.sol#Vault.withdraw(uint256)",
                "category": "write",
            }
        ]
    },
    "semantics": {
        "authorizationFacts": [
            {
                "id": "src/Vault.sol#Vault.withdraw(uint256)",
                "contractId": "src/Vault.sol#Vault",
                "functionId": "src/Vault.sol#Vault.withdraw(uint256)",
                "scopeKind": "function",
                "verdict": "unprotected",
                "principalKind": "unknown",
                "dominance": "none",
                "reasons": ["guard.absent"],
            },
            {
                "id": "src/Vault.sol#Vault.adminSweep(address)",
                "contractId": "src/Vault.sol#Vault",
                "functionId": "src/Vault.sol#Vault.adminSweep(address)",
                "scopeKind": "function",
                "verdict": "protected",
                "principalKind": "owner",
                "dominance": "full",
                "reasons": ["guard.onlyOwner"],
            },
            {
                "id": "src/Vault.sol#Vault._internalTransfer(address,uint256)",
                "contractId": "src/Vault.sol#Vault",
                "functionId": "src/Vault.sol#Vault._internalTransfer(address,uint256)",
                "scopeKind": "function",
                "verdict": "unknown",
                "principalKind": "unknown",
                "dominance": "unknown",
                "reasons": ["non_entry_scope"],
            },
            {
                "id": "src/Vault.sol#Vault._deadHelper()",
                "contractId": "src/Vault.sol#Vault",
                "functionId": "src/Vault.sol#Vault._deadHelper()",
                "scopeKind": "function",
                "verdict": "unknown",
                "principalKind": "unknown",
                "dominance": "unknown",
                "reasons": ["non_entry_scope"],
            },
        ]
    },
}

SAMPLE_EVIDENCE_JSON: dict[str, Any] = {
    "available": True,
    "roots": [
        {
            "functionId": "src/Vault.sol#Vault.withdraw(uint256)",
            "category": "write",
            "flows": [
                {
                    "number": 1,
                    "result": "external_call",
                    "status": "complete",
                    "conditions": [{"expression": "balances[msg.sender] >= amount"}],
                    "steps": [{"kind": "call"}, {"kind": "state_write"}],
                    "stateWrites": [{"symbol": "balances"}],
                }
            ],
        }
    ],
}


def test_parse_w3goaudit_console_findings_template_ids_and_via_fix_here() -> None:
    findings, main_contracts = w3goaudit_server.parse_w3goaudit_console_findings(
        SAMPLE_VERBOSE_STDOUT
    )
    assert len(main_contracts) == 2
    assert main_contracts[0]["name"] == "WellUpgradeable"
    assert main_contracts[0]["entry_points"] == 23

    assert len(findings) == 3
    f0 = findings[0]
    assert f0["detector"] == "CRITICAL-DELEGATECALL-USER-INPUT"
    assert f0["impact"] == "Critical"
    assert f0["confidence"] == "Medium"
    assert f0["location"]["file"] == "lib/oz/AddressUpgradeable.sol"
    assert f0["location"]["lines"] == [171, 171]
    assert f0["location"]["function"] == "functionDelegateCall"
    assert f0["fix_here"] == "WellUpgradeable.upgradeToAndCall"
    assert "WellUpgradeable.upgradeToAndCall" in (f0["via"] or "")
    assert "proxy storage context" in f0["description"]

    f1 = findings[1]
    assert f1["detector"] == "HIGH-REENTRANCY-PATTERN"
    assert f1["impact"] == "High"
    assert f1["location"]["file"] == "src/SimpleDAO.sol"
    assert f1["location"]["contract"] == "SimpleDAO"
    assert f1["location"]["function"] == "withdraw"
    assert f1["location"]["lines"] == [19, 19]


def test_filter_w3goaudit_findings_by_location_direct_and_fix_here() -> None:
    findings, _ = w3goaudit_server.parse_w3goaudit_console_findings(SAMPLE_VERBOSE_STDOUT)

    direct = w3goaudit_server.filter_w3goaudit_findings_by_location(
        findings,
        file="src/SimpleDAO.sol",
        contract="SimpleDAO",
        function="withdraw",
        line_start=16,
        line_end=20,
    )
    assert len(direct) == 2
    assert {f["detector"] for f in direct} == {
        "HIGH-REENTRANCY-PATTERN",
        "MEDIUM-UNCHECKED-LOWLEVEL-CALL",
    }

    # Inherited library sink traced via `fix_here: WellUpgradeable.upgradeToAndCall`
    traced = w3goaudit_server.filter_w3goaudit_findings_by_location(
        findings,
        file="src/WellUpgradeable.sol",
        contract="WellUpgradeable",
        function="upgradeToAndCall",
    )
    assert len(traced) == 1
    assert traced[0]["detector"] == "CRITICAL-DELEGATECALL-USER-INPUT"

    miss = w3goaudit_server.filter_w3goaudit_findings_by_location(
        findings,
        file="src/SimpleDAO.sol",
        contract="SimpleDAO",
        function="donate",
    )
    assert miss == []


async def test_run_scan_and_query_findings_mocked_scope_prioritization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "SimpleDAO.sol").write_text("contract SimpleDAO {}", encoding="utf-8")
    (src_dir / "WellUpgradeable.sol").write_text("contract WellUpgradeable {}", encoding="utf-8")

    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        w3goaudit_server, "artifact_store", w3goaudit_server.ArtifactStore(tmp_path / "art")
    )
    monkeypatch.setattr(w3goaudit_server, "detect_w3goaudit_version", lambda _b=None: "0.8.0")

    async def fake_scan(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool, str | None]:
        return (0, SAMPLE_VERBOSE_STDOUT, "", False, "/fake/w3goaudit")

    monkeypatch.setattr(w3goaudit_server, "_exec_w3goaudit_scan", fake_scan)

    # Scope prioritization puts src/SimpleDAO.sol ahead of unrelated findings when capped
    res = await w3goaudit_server.run_scan(
        target_path=".",
        scope_files=["src/SimpleDAO.sol"],
        max_findings=1,
    )
    assert res.is_error is False
    data = res.structured_content
    assert data is not None
    assert data["status"] == "ok"
    assert data["total_finding_count"] == 3
    assert data["in_scope_finding_count"] == 2
    assert data["finding_count"] == 1
    assert data["truncated"] is True
    assert data["findings"][0]["location"]["file"] == "src/SimpleDAO.sol"
    assert data["findings"][0]["detector"] == "HIGH-REENTRANCY-PATTERN"
    assert data["resource_uri"].startswith("veriagent://runs/")
    assert data["sha256"]

    # query_findings reuses cached_resource_uri without re-invoking w3goaudit
    async def fail_if_called(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Should have reused cached_resource_uri")

    monkeypatch.setattr(w3goaudit_server, "_exec_w3goaudit_scan", fail_if_called)

    qres = await w3goaudit_server.query_findings(
        target_path=".",
        file="src/SimpleDAO.sol",
        contract="SimpleDAO",
        function="withdraw",
        line_start=18,
        line_end=20,
        cached_resource_uri=data["resource_uri"],
    )
    assert qres.is_error is False
    qdata = qres.structured_content
    assert qdata is not None
    assert qdata["matched_count"] == 2
    assert qdata["line_verified"] is True

    # Non-.sol file -> server-owned not_applicable
    na_res = await w3goaudit_server.query_findings(target_path=".", file="README.md")
    assert na_res.is_error is False
    assert na_res.structured_content is not None
    assert na_res.structured_content["status"] == "not_applicable"

    # Sandbox violation -> is_error=True
    esc_res = await w3goaudit_server.run_scan(target_path="../../outside")
    assert esc_res.is_error is True
    assert esc_res.structured_content is not None
    assert esc_res.structured_content["error_code"] == "SANDBOX_VIOLATION"


async def test_get_auth_and_workflows_project_vs_hypothesis_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text("contract Vault {}", encoding="utf-8")
    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        w3goaudit_server, "artifact_store", w3goaudit_server.ArtifactStore(tmp_path / "art")
    )
    monkeypatch.setattr(w3goaudit_server, "detect_w3goaudit_version", lambda _b=None: "0.8.0")

    async def fake_build(*args: Any, **kwargs: Any) -> Any:
        ev = SAMPLE_EVIDENCE_JSON if kwargs.get("function") == "withdraw" else None
        return (0, SAMPLE_DB_JSON, ev, "", False, "/fake/w3goaudit")

    monkeypatch.setattr(w3goaudit_server, "_exec_w3goaudit_build_and_extract", fake_build)

    # 1. Project-level RECON call: must NOT emit top-level auth_verdict / guard_proved
    recon_res = await w3goaudit_server.get_auth_and_workflows(
        target_path=".",
        scope_files=["src/Vault.sol"],
    )
    assert recon_res.is_error is False
    rdata = recon_res.structured_content
    assert rdata is not None
    assert "auth_verdict" not in rdata
    assert "guard_proved" not in rdata
    assert rdata["authorization_count"] == 4
    assert "Vault.withdraw" in rdata["summary"]["unprotected_or_takeover_entry_points"]
    assert "Vault.adminSweep" in rdata["summary"]["protected_functions"]

    # 2. Hypothesis-level unprotected public function -> reachable, not guard-proved
    unprot_res = await w3goaudit_server.get_auth_and_workflows(
        target_path=".",
        file="src/Vault.sol",
        contract="Vault",
        function="withdraw",
    )
    assert unprot_res.is_error is False
    udata = unprot_res.structured_content
    assert udata is not None
    assert udata["auth_verdict"] == "unprotected"
    assert udata["reachable_from_public"] is True
    assert udata["guard_blocks_attack"] is False
    assert udata["guard_proved"] is False
    assert udata["workflow_count"] == 1

    # 3. Hypothesis-level protected function -> auth_verdict="protected", guard_proved=True
    prot_res = await w3goaudit_server.get_auth_and_workflows(
        target_path=".",
        file="src/Vault.sol",
        contract="Vault",
        function="adminSweep",
    )
    assert prot_res.is_error is False
    pdata = prot_res.structured_content
    assert pdata is not None
    assert pdata["auth_verdict"] == "protected"
    assert pdata["guard_proved"] is True
    assert pdata["guard_blocks_attack"] is True

    # 4. Internal function called by public `withdraw` via callGraph -> reachable_from_public=True
    int_res = await w3goaudit_server.get_auth_and_workflows(
        target_path=".",
        file="src/Vault.sol",
        contract="Vault",
        function="_internalTransfer",
    )
    assert int_res.is_error is False
    idata = int_res.structured_content
    assert idata is not None
    assert idata["reachable_from_public"] is True
    assert idata["guard_proved"] is False

    # 5. Uncalled private helper -> reachable_from_public=False
    priv_res = await w3goaudit_server.get_auth_and_workflows(
        target_path=".",
        file="src/Vault.sol",
        contract="Vault",
        function="_deadHelper",
    )
    assert priv_res.is_error is False
    prdata = priv_res.structured_content
    assert prdata is not None
    assert prdata["reachable_from_public"] is False


def test_w3goaudit_plus_slither_multi_engine_l2_confirmation_and_guard_rejection() -> None:
    """Verify zero-core-edit VerdictEngine integration (ADR D2, D3)."""
    loc = CodeLocation(
        file="src/Vault.sol",
        contract="Vault",
        function="withdraw",
        line_start=15,
        line_end=22,
    )
    hyp = VulnerabilityHypothesis(
        vulnerability_type=VulnerabilityType.REENTRANCY,
        target_location=loc,
        trigger_condition="Recursive withdraw before state update",
        rationale="External call precedes balance update",
    )

    slither_spec = ToolSpec(
        server="slither",
        name="query_findings",
        full_name="slither.query_findings",
        description="Slither query",
        read_only_hint=True,
        meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
    )
    w3_static_spec = ToolSpec(
        server="w3goaudit",
        name="query_findings",
        full_name="w3goaudit.query_findings",
        description="W3GoAudit query",
        read_only_hint=True,
        meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
    )
    w3_struct_spec = ToolSpec(
        server="w3goaudit",
        name="get_auth_and_workflows",
        full_name="w3goaudit.get_auth_and_workflows",
        description="W3GoAudit auth & workflows",
        read_only_hint=True,
        meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STRUCTURE, stage=1),
    )

    slither_run = ToolRun(
        server="slither",
        tool="query_findings",
        args_hash="a" * 64,
        status=ToolRunStatus.OK,
        target_location=loc,
        hypothesis_id=hyp.hypothesis_id,
    )
    w3_static_run = ToolRun(
        server="w3goaudit",
        tool="query_findings",
        args_hash="b" * 64,
        status=ToolRunStatus.OK,
        target_location=loc,
        hypothesis_id=hyp.hypothesis_id,
    )
    w3_struct_run = ToolRun(
        server="w3goaudit",
        tool="get_auth_and_workflows",
        args_hash="c" * 64,
        status=ToolRunStatus.OK,
        target_location=loc,
        hypothesis_id=hyp.hypothesis_id,
    )

    ev_slither = extract_evidence_from_result(
        ExecutionResult(
            execution_id="EXE-1",
            step_id="S1",
            tool_name="slither.query_findings",
            status=ToolRunStatus.OK,
            tool_run=slither_run,
            output=ToolOutput(
                data={"matched_count": 1, "findings": [{"detector": "reentrancy-eth"}]}
            ),
        ),
        slither_spec,
        fallback_location=loc,
    )
    ev_w3_static = extract_evidence_from_result(
        ExecutionResult(
            execution_id="EXE-2",
            step_id="S2",
            tool_name="w3goaudit.query_findings",
            status=ToolRunStatus.OK,
            tool_run=w3_static_run,
            output=ToolOutput(
                data={
                    "matched_count": 1,
                    "line_verified": True,
                    "findings": [{"detector": "HIGH-REENTRANCY-PATTERN"}],
                }
            ),
        ),
        w3_static_spec,
        fallback_location=loc,
    )
    ev_w3_trace = extract_evidence_from_result(
        ExecutionResult(
            execution_id="EXE-3",
            step_id="S3",
            tool_name="w3goaudit.get_auth_and_workflows",
            status=ToolRunStatus.OK,
            tool_run=w3_struct_run,
            output=ToolOutput(
                data={
                    "auth_verdict": "unprotected",
                    "reachable_from_public": True,
                    "guard_blocks_attack": False,
                    "guard_proved": False,
                }
            ),
        ),
        w3_struct_spec,
        fallback_location=loc,
    )

    coverage = CoverageReport(
        hypothesis_id=hyp.hypothesis_id,
        complete=True,
        items=[
            CoverageItem(
                tool_name="w3goaudit.get_auth_and_workflows",
                capability="structure",
                stage=1,
                satisfied=True,
                status=ToolRunStatus.OK,
            ),
            CoverageItem(
                tool_name="slither.query_findings",
                capability="static",
                stage=2,
                satisfied=True,
                status=ToolRunStatus.OK,
            ),
            CoverageItem(
                tool_name="w3goaudit.query_findings",
                capability="static",
                stage=2,
                satisfied=True,
                status=ToolRunStatus.OK,
            ),
        ],
    )

    engine = VerdictEngine()
    decision = engine.evaluate(
        hyp,
        coverage,
        [w3_struct_run, slither_run, w3_static_run],
        [*ev_slither, *ev_w3_static, *ev_w3_trace],
    )
    assert decision.status == HypothesisStatus.CONFIRMED
    assert decision.verification_level == VerificationLevel.L2
    assert decision.independent_static_engines == ["slither", "w3goaudit"]

    # Protected auth verdict from w3goaudit proves guard -> REJECTED after full coverage
    ev_protected = extract_evidence_from_result(
        ExecutionResult(
            execution_id="EXE-4",
            step_id="S4",
            tool_name="w3goaudit.get_auth_and_workflows",
            status=ToolRunStatus.OK,
            tool_run=w3_struct_run,
            output=ToolOutput(
                data={
                    "auth_verdict": "protected",
                    "reachable_from_public": True,
                    "guard_blocks_attack": True,
                    "guard_proved": True,
                }
            ),
        ),
        w3_struct_spec,
        fallback_location=loc,
    )
    rejected = engine.evaluate(hyp, coverage, [w3_struct_run], ev_protected)
    assert rejected.status == HypothesisStatus.REJECTED


async def test_w3goaudit_stdio_mcp_hub_integration(tmp_path: Path) -> None:
    """Spawn real w3goaudit MCP server over stdio via mcp_servers.json and verify tools."""
    src_sample = REPO_ROOT / "samples" / "smartbugs" / "simple_dao.sol"
    target_sol = tmp_path / "simple_dao.sol"
    shutil.copy2(src_sample, target_sol)

    config_path = REPO_ROOT / "mcp_servers.json"
    hub = McpClientHub.from_config_file(
        config_path,
        workspace_root=tmp_path,
        only_servers={"w3goaudit"},
    )
    async with hub:
        # Phase-aware lazy-start: SCOPING must NOT start w3goaudit
        scoping_tools = await hub.list_tools(phase=AuditPhase.SCOPING)
        assert scoping_tools == []
        assert hub.is_server_running("w3goaudit") is False

        # RECON lazy-starts w3goaudit and exposes run_scan + get_auth_and_workflows
        recon_tools = await hub.list_tools(phase=AuditPhase.RECON)
        assert hub.is_server_running("w3goaudit") is True
        recon_names = {t.full_name for t in recon_tools}
        assert recon_names == {"w3goaudit.run_scan", "w3goaudit.get_auth_and_workflows"}

        verify_tools = await hub.list_tools(phase=AuditPhase.VERIFY)
        verify_names = {t.full_name for t in verify_tools}
        assert verify_names == {"w3goaudit.query_findings", "w3goaudit.get_auth_and_workflows"}

        by_name = {t.full_name: t for t in [*recon_tools, *verify_tools]}
        assert by_name["w3goaudit.run_scan"].meta.capability == ToolCapability.STATIC
        assert by_name["w3goaudit.run_scan"].meta.stage == 2
        assert by_name["w3goaudit.query_findings"].meta.capability == ToolCapability.STATIC
        assert by_name["w3goaudit.query_findings"].meta.stage == 2
        assert (
            by_name["w3goaudit.get_auth_and_workflows"].meta.capability == ToolCapability.STRUCTURE
        )
        assert by_name["w3goaudit.get_auth_and_workflows"].meta.stage == 1

        if w3goaudit_server.find_w3goaudit_binary() is None:
            pytest.skip("w3goaudit binary not installed in environment")

        # Live scan on real SimpleDAO over stdio
        scan_res = await hub.call_tool("w3goaudit.run_scan", {"target_path": "."})
        assert scan_res.status == ToolRunStatus.OK
        assert scan_res.output is not None
        scan_data = scan_res.output.data
        assert scan_data["total_finding_count"] >= 1
        detectors = {f["detector"] for f in scan_data["findings"]}
        assert "HIGH-REENTRANCY-PATTERN" in detectors
        uri = scan_data["resource_uri"]
        assert uri.startswith("veriagent://runs/")

        # Resource read over MCP stdio
        raw_artifact = await hub.read_resource("w3goaudit", uri)
        assert "HIGH-REENTRANCY-PATTERN" in raw_artifact

        # Hypothesis-level query reusing cached resource URI
        query_res = await hub.call_tool(
            "w3goaudit.query_findings",
            {
                "target_path": ".",
                "file": "simple_dao.sol",
                "contract": "SimpleDAO",
                "function": "withdraw",
                "line_start": 16,
                "line_end": 20,
                "cached_resource_uri": uri,
            },
        )
        assert query_res.status == ToolRunStatus.OK
        assert query_res.output is not None
        assert query_res.output.data["matched_count"] >= 1
        assert query_res.output.data["line_verified"] is True

        # Auth & workflow extraction on SimpleDAO.withdraw over stdio
        auth_res = await hub.call_tool(
            "w3goaudit.get_auth_and_workflows",
            {
                "target_path": ".",
                "file": "simple_dao.sol",
                "contract": "SimpleDAO",
                "function": "withdraw",
            },
        )
        assert auth_res.status == ToolRunStatus.OK
        assert auth_res.output is not None
        auth_data = auth_res.output.data
        assert auth_data["reachable_from_public"] is True
        assert auth_data["guard_proved"] is False
        assert auth_data["workflow_count"] >= 1
