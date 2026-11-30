"""Comprehensive REPL E2E integration tests (ADR D4, D6, D10, D12).

Covers:
1. Cross-session `project_store.sqlite` memory:
   - Session 1 REPL generates and persists CONFIRMED L3 finding + evidence.
   - Session 2 REPL on unchanged code reloads prior findings into L5 and skips redundant runs.
   - Modifying 1 line in `src/Vault.sol` (both across sessions and mid-session in REPL)
     detects SHA-256 hash / workspace_epoch change, marks affected hypothesis STALE,
     invalidates stale CoverageGate satisfaction, and requires fresh re-verification.
2. Full REPL command suite (`/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`)
   including Markdown + JSON report generation and Human-in-the-loop `N` (`DENIED`)
   approval gating with smooth alternative re-plan and anti-infinite-loop guard.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from veriagent.cli import ModeController, ReplApprovalPolicy
from veriagent.core.agent_loop import AgentLoop
from veriagent.core.context_manager import ContextManager
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.orchestrator import Orchestrator
from veriagent.core.planner import Planner
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.report.generator import ReportGenerator
from veriagent.schemas import (
    AuditPhase,
    AuditTaskRequest,
    BudgetConfig,
    CodeLocation,
    ContextRequest,
    ExecutionResult,
    HypothesisStatus,
    OperationMode,
    SessionStatus,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VerificationLevel,
)

_VAULT_V1 = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        unchecked {
            balances[msg.sender] -= amount;
        }
    }
}
"""

_VAULT_V2_MODIFIED = _VAULT_V1.replace(
    'require(balances[msg.sender] >= amount, "insufficient");',
    'require(balances[msg.sender] >= amount, "insufficient balance"); // 1-line edit',
)

_TOKEN_V1 = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Token {
    mapping(address => uint256) public balances;
    function mint(address to, uint256 amt) external {
        balances[to] += amt;
    }
}
"""


def _create_smoke_vault_fixture(workspace: Path) -> None:
    """Create a self-contained project matching `.veriagent/smoke_vault`."""
    (workspace / "src").mkdir(parents=True, exist_ok=True)
    (workspace / "test").mkdir(parents=True, exist_ok=True)
    (workspace / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\n',
        encoding="utf-8",
    )
    (workspace / "src" / "Vault.sol").write_text(_VAULT_V1, encoding="utf-8")
    (workspace / "src" / "Token.sol").write_text(_TOKEN_V1, encoding="utf-8")


class _MockReplHub:
    """Deterministic MCP hub mock with realistic read-only & side-effect tools."""

    def __init__(self, *, poc_passes: bool = True) -> None:
        self.poc_passes = poc_passes
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._specs: dict[str, ToolSpec] = {
            s.full_name: s
            for s in [
                ToolSpec(
                    server="fs",
                    name="read_file",
                    full_name="fs.read_file",
                    description="Read source file",
                    input_schema={
                        "type": "object",
                        "properties": {"file": {"type": "string"}},
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[
                            AuditPhase.SCOPING,
                            AuditPhase.RECON,
                            AuditPhase.HYPOTHESIS,
                            AuditPhase.VERIFY,
                        ],
                        capability=ToolCapability.STRUCTURE,
                        stage=1,
                    ),
                ),
                ToolSpec(
                    server="slither",
                    name="analyze_project",
                    full_name="slither.analyze_project",
                    description="Static analysis scan",
                    input_schema={
                        "type": "object",
                        "properties": {"file": {"type": "string"}},
                    },
                    read_only_hint=True,
                    meta=ToolMeta(
                        phases=[AuditPhase.RECON, AuditPhase.VERIFY],
                        capability=ToolCapability.STATIC,
                        stage=2,
                    ),
                ),
                ToolSpec(
                    server="foundry",
                    name="run_test",
                    full_name="foundry.run_test",
                    description="Run Foundry PoC test",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "file": {"type": "string"},
                            "match_path": {"type": "string"},
                            "hypothesis_id": {"type": "string"},
                        },
                    },
                    read_only_hint=False,
                    destructive_hint=False,
                    meta=ToolMeta(
                        phases=[AuditPhase.VERIFY],
                        capability=ToolCapability.DYNAMIC,
                        stage=3,
                    ),
                ),
            ]
        }

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]:
        if phase is None:
            return list(self._specs.values())
        return [s for s in self._specs.values() if phase in s.meta.phases]

    async def get_tool(self, full_name: str) -> ToolSpec | None:
        return self._specs.get(full_name)

    async def initialize_server(self, server_name: str) -> str:
        return "0.1.0"

    async def read_resource(self, server_name: str, uri: str) -> str:
        return "{}"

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
        self.calls.append((full_name, dict(arguments)))
        srv, tool = full_name.split(".", 1)
        target_file = str(arguments.get("match_path") or arguments.get("file") or "src/Vault.sol")
        run = ToolRun(
            server=srv,
            tool=tool,
            tool_version="0.1.0",
            args_hash=f"h-{len(self.calls)}",
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            target_location=CodeLocation(file=target_file),
            status=ToolRunStatus.OK,
            summary=f"executed {full_name} on {target_file}",
            resource_uri=f"veriagent://runs/RUN-{len(self.calls)}/out.json",
            sha256="a" * 64,
        )
        if full_name == "foundry.run_test":
            data: dict[str, Any] = {
                "passed": self.poc_passes,
                "poc_lint_passed": True,
                "exit_code": 0 if self.poc_passes else 1,
                "match_path": target_file,
            }
            if not self.poc_passes:
                data["reverted_at_guard"] = True
                data["guard_proved"] = True
        elif full_name == "slither.analyze_project":
            data = {
                "findings": [{"check": "reentrancy-eth", "file": target_file}],
                "matched_count": 1,
                "line_verified": True,
            }
        else:
            data = {
                "file": target_file,
                "reachable_from_public": True,
                "content": _VAULT_V1,
            }
        return ExecutionResult(
            execution_id=f"EXE-{len(self.calls)}",
            step_id=f"STP-{len(self.calls)}",
            tool_name=full_name,
            status=ToolRunStatus.OK,
            tool_run=run,
            output=ToolOutput(data=data),
            duration_ms=5,
        )


class _ScriptedLlm:
    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self._replies = list(replies)
        self.seen_messages: list[str] = []

    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.seen_messages.append(str(messages[0]["content"]))
        if not self._replies:
            return {"text": "No further scripted actions", "tool_calls": []}
        return self._replies.pop(0)


def _build_repl_stack(
    *,
    workspace: Path,
    store: ProjectStore,
    project_id: str,
    hub: _MockReplHub,
    llm: _ScriptedLlm,
    policy: ReplApprovalPolicy,
    trace_path: Path,
) -> tuple[ModeController, AgentLoop, Orchestrator, ContextManager, CoverageGate]:
    trace = TraceLogger(trace_path)
    gate = CoverageGate(hub, store, project_id)
    orch = Orchestrator(hub, store, project_id, trace_logger=trace, coverage_gate=gate)
    ctx_mgr = ContextManager(hub, store, project_id)
    planner = Planner(llm, ctx_mgr, hub)
    loop = AgentLoop(
        planner=planner,
        orchestrator=orch,
        coverage_gate=gate,
        verdict_engine=VerdictEngine(),
        context_manager=ctx_mgr,
        catalog=hub,
        store=store,
        project_id=project_id,
        approval_policy=policy,
        trace_logger=trace,
    )
    ctrl = ModeController(
        agent_loop=loop,
        orchestrator=orch,
        coverage_gate=gate,
        catalog=hub,
        store=store,
        project_id=project_id,
        approval_policy=policy,
        workspace_root=workspace,
        context_manager=ctx_mgr,
    )
    return ctrl, loop, orch, ctx_mgr, gate


async def test_repl_cross_session_memory_and_stale_detection(tmp_path: Path) -> None:
    """Test Session 1 save -> Session 2 unchanged reload -> Session 3 1-line edit STALE."""
    workspace = tmp_path / "smoke_vault"
    _create_smoke_vault_fixture(workspace)
    db_path = tmp_path / "memory" / "project_store.sqlite"
    report_dir = tmp_path / "reports"

    # ======================================================================
    # SESSION 1: Create hypotheses, verify Vault.sol via REPL, persist finding
    # ======================================================================
    hub_s1 = _MockReplHub(poc_passes=True)
    llm_s1 = _ScriptedLlm(
        [
            # /scope src/Vault.sol -> inspect Vault.sol
            {
                "text": "Inspect Vault.sol in SCOPING",
                "tool_calls": [
                    {"id": "s1-1", "name": "fs.read_file", "arguments": {"file": "src/Vault.sol"}}
                ],
            },
            # /verify <hyp_vault> -> run PoC test and prove L3 reentrancy
            {
                "text": "Run Foundry PoC for Vault reentrancy",
                "tool_calls": [
                    {
                        "id": "s1-2",
                        "name": "foundry.run_test",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            },
        ]
    )

    with ProjectStore(db_path) as store_s1:
        proj_s1 = store_s1.get_or_create_project(workspace)
        policy_yes = ReplApprovalPolicy(prompt_fn=lambda _s, _t: "y")
        ctrl_s1, _loop_s1, _orch_s1, _ctx_s1, _gate_s1 = _build_repl_stack(
            workspace=workspace,
            store=store_s1,
            project_id=proj_s1.project_id,
            hub=hub_s1,
            llm=llm_s1,
            policy=policy_yes,
            trace_path=tmp_path / "trace_s1.jsonl",
        )
        req_s1 = AuditTaskRequest(
            audit_target=str(workspace),
            operation_mode=OperationMode.REPL,
        )

        # Register Vault hypothesis via /hypo add
        res_scope = await ctrl_s1.handle_repl_command(req_s1, "/scope src/Vault.sol")
        assert res_scope.data["scope"] == ["src/Vault.sol"]

        res_add_v = await ctrl_s1.handle_repl_command(
            req_s1,
            "/hypo add REENTRANCY src/Vault.sol withdraw -- External call before balance update",
        )
        hyp_vault_id = res_add_v.data["hypothesis_id"]

        # Also register an independent Token hypothesis & confirm it via /run + /verify
        res_add_t = await ctrl_s1.handle_repl_command(
            req_s1,
            "/hypo add ACCESS_CONTROL src/Token.sol mint -- Unprotected mint()",
        )
        hyp_token_id = res_add_t.data["hypothesis_id"]

        # Verify Vault hypothesis -> approved -> L3 CONFIRMED
        res_verify = await ctrl_s1.handle_repl_command(req_s1, f"/verify {hyp_vault_id}")
        assert hyp_vault_id in res_verify.data["concluded_hypotheses"]
        assert "CONFIRMED" in res_verify.output

        # Manually confirm Token via /run + update so we can test selective STALE
        res_run_t = await ctrl_s1.handle_repl_command(
            req_s1,
            f'/run foundry.run_test {{"file": "src/Token.sol", "hypothesis_id": "{hyp_token_id}"}}',
        )
        assert "ok" in res_run_t.output
        assert len(store_s1.list_evidence_for_hypothesis(hyp_token_id)) == 1
        store_s1.update_hypothesis_status(hyp_token_id, HypothesisStatus.IN_PROGRESS)
        store_s1.update_hypothesis_status(
            hyp_token_id,
            HypothesisStatus.CONFIRMED,
            verification_level=VerificationLevel.L3,
        )

        # Finalize via /report & generate Markdown + JSON reports
        res_report = await ctrl_s1.handle_repl_command(req_s1, "/report")
        assert res_report.should_exit is True
        assert "Report finalized: 1 finding(s)" in res_report.output

        session_out_s1 = _loop_s1.finalize_report(req_s1.audit_id)
        assert len(session_out_s1.findings) == 1
        assert session_out_s1.findings[0].hypothesis_id == hyp_vault_id
        assert session_out_s1.findings[0].verification_level == VerificationLevel.L3
        assert len(session_out_s1.evidence_records) >= 1

        reporter = ReportGenerator(
            output_dir=report_dir,
            trace_path=tmp_path / "trace_s1.jsonl",
        )
        paths = reporter.generate_report(session_out_s1, ["markdown", "json"])
        assert paths["markdown"].is_file()
        assert paths["json"].is_file()
        md_text = paths["markdown"].read_text(encoding="utf-8")
        json_payload = json.loads(paths["json"].read_text(encoding="utf-8"))
        assert "REENTRANCY" in md_text
        assert json_payload["findings"][0]["status"] == "CONFIRMED"

    # ======================================================================
    # SESSION 2: Unchanged code on same project_store.sqlite -> reuse findings
    # ======================================================================
    hub_s2 = _MockReplHub(poc_passes=True)
    llm_s2 = _ScriptedLlm([])

    with ProjectStore(db_path) as store_s2:
        proj_s2 = store_s2.get_or_create_project(workspace)
        assert proj_s2.project_id == proj_s1.project_id

        ctrl_s2, _loop_s2, orch_s2, ctx_s2, gate_s2 = _build_repl_stack(
            workspace=workspace,
            store=store_s2,
            project_id=proj_s2.project_id,
            hub=hub_s2,
            llm=llm_s2,
            policy=ReplApprovalPolicy(prompt_fn=lambda _s, _t: "y"),
            trace_path=tmp_path / "trace_s2.jsonl",
        )
        req_s2 = AuditTaskRequest(
            audit_target=str(workspace),
            operation_mode=OperationMode.REPL,
        )

        # Sync detects ZERO changes; no hypotheses require re-verification
        status_s2 = await ctrl_s2.handle_repl_command(req_s2, "/status")
        assert status_s2.data["stale_count"] == 0
        assert status_s2.data["file_sync"]["modified"] == []
        assert status_s2.data["coverage"][hyp_vault_id]["status"] == "CONFIRMED"
        assert status_s2.data["coverage"][hyp_vault_id]["complete"] is True
        assert store_s2.get_hypotheses_requiring_verification(proj_s2.project_id) == []

        # Prior findings are automatically injected into AuditContext (prompt layer L5)
        audit_ctx = await ctx_s2.get_context(
            ContextRequest(audit_id=req_s2.audit_id, current_phase=AuditPhase.HYPOTHESIS)
        )
        assert any(row["hypothesis_id"] == hyp_vault_id for row in audit_ctx.prior_findings_summary)
        assert any(f.hypothesis_id == hyp_vault_id for f in audit_ctx.confirmed_findings)

        # Zero redundant tool calls executed in Session 2!
        assert hub_s2.calls == []
        assert orch_s2.workspace_epoch == 0

        # ==================================================================
        # MID-SESSION EDIT: Modify 1 line in src/Vault.sol while REPL is open
        # ==================================================================
        (workspace / "src" / "Vault.sol").write_text(_VAULT_V2_MODIFIED, encoding="utf-8")

        status_after_edit = await ctrl_s2.handle_repl_command(req_s2, "/status")
        assert status_after_edit.data["file_sync"]["modified"] == ["src/Vault.sol"]
        assert status_after_edit.data["workspace_epoch"] == 1
        assert status_after_edit.data["stale_count"] == 1
        # Vault hypothesis is now STALE and CoverageGate refuses old Session 1 runs!
        assert status_after_edit.data["coverage"][hyp_vault_id]["status"] == "STALE"
        assert status_after_edit.data["coverage"][hyp_vault_id]["complete"] is False
        assert "foundry.run_test" in status_after_edit.data["coverage"][hyp_vault_id]["missing"]
        # Untouched Token.sol hypothesis remains CONFIRMED!
        assert status_after_edit.data["coverage"][hyp_token_id]["status"] == "CONFIRMED"
        assert status_after_edit.data["coverage"][hyp_token_id]["complete"] is True

        # Prior findings summary exposes STALE status for L5 prompt awareness
        prior_summary = store_s2.get_prior_findings_summary(proj_s2.project_id)
        vault_summary = next(r for r in prior_summary if r["hypothesis_id"] == hyp_vault_id)
        assert vault_summary["hypothesis_status"] == "STALE"

        # Only the STALE hypothesis requires re-verification
        pending = store_s2.get_hypotheses_requiring_verification(proj_s2.project_id)
        assert [h.hypothesis_id for h in pending] == [hyp_vault_id]

    # ======================================================================
    # SESSION 3: Re-verify STALE hypothesis requires fresh tool run
    # ======================================================================
    hub_s3 = _MockReplHub(poc_passes=True)
    llm_s3 = _ScriptedLlm(
        [
            # First turn only reads file -> NOT enough to satisfy CoverageGate
            # (must NOT reuse Session 1's old PoC!)
            {
                "text": "Read updated Vault.sol",
                "tool_calls": [
                    {"id": "s3-1", "name": "fs.read_file", "arguments": {"file": "src/Vault.sol"}}
                ],
            },
            # Second turn runs fresh PoC on updated Vault.sol -> now concludes CONFIRMED
            {
                "text": "Re-run Foundry PoC on modified Vault.sol",
                "tool_calls": [
                    {
                        "id": "s3-2",
                        "name": "foundry.run_test",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            },
        ]
    )

    with ProjectStore(db_path) as store_s3:
        proj_s3 = store_s3.get_or_create_project(workspace)
        ctrl_s3, _loop_s3, _orch_s3, _ctx_s3, _gate_s3 = _build_repl_stack(
            workspace=workspace,
            store=store_s3,
            project_id=proj_s3.project_id,
            hub=hub_s3,
            llm=llm_s3,
            policy=ReplApprovalPolicy(prompt_fn=lambda _s, _t: "y"),
            trace_path=tmp_path / "trace_s3.jsonl",
        )
        req_s3 = AuditTaskRequest(
            audit_target=str(workspace),
            operation_mode=OperationMode.REPL,
        )

        # Turn 1: only fs.read_file -> must NOT falsely conclude using Session 1 PoC!
        v1 = await ctrl_s3.handle_repl_command(req_s3, f"/verify {hyp_vault_id}")
        assert v1.data["concluded_hypotheses"] == []
        h_mid = store_s3.get_hypothesis(hyp_vault_id)
        assert h_mid is not None and h_mid.status == HypothesisStatus.IN_PROGRESS

        # Turn 2: fresh foundry.run_test -> now concludes CONFIRMED
        v2 = await ctrl_s3.handle_repl_command(req_s3, f"/verify {hyp_vault_id}")
        assert hyp_vault_id in v2.data["concluded_hypotheses"]
        h_final = store_s3.get_hypothesis(hyp_vault_id)
        assert h_final is not None and h_final.status == HypothesisStatus.CONFIRMED


async def test_repl_all_commands_and_denied_replan_no_crash_no_loop(tmp_path: Path) -> None:
    """Verify /scope, /hypo, /verify, /run, /report and N (DENIED) re-plan + loop bound."""
    workspace = tmp_path / "smoke_vault_repl"
    _create_smoke_vault_fixture(workspace)
    db_path = tmp_path / "memory" / "repl_store.sqlite"

    hub = _MockReplHub(poc_passes=True)
    llm = _ScriptedLlm(
        [
            # /scope src/Vault.sol -> read-only fs.read_file (auto-approved)
            {
                "text": "Inspect Vault.sol scope",
                "tool_calls": [
                    {"id": "1", "name": "fs.read_file", "arguments": {"file": "src/Vault.sol"}}
                ],
            },
            # /verify <hyp> -> proposes side-effect foundry.run_test -> user presses N (DENIED)
            {
                "text": "Run Foundry PoC",
                "tool_calls": [
                    {
                        "id": "2",
                        "name": "foundry.run_test",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            },
            # Next turn after DENIED -> re-plans to read-only fs.read_file alternative
            {
                "text": "Re-plan with read-only inspection after denial",
                "tool_calls": [
                    {"id": "3", "name": "fs.read_file", "arguments": {"file": "src/Vault.sol"}}
                ],
            },
        ]
    )

    prompt_calls: list[str] = []

    def deny_prompt(step: Any, spec: ToolSpec) -> str:
        prompt_calls.append(spec.full_name)
        return "N"

    with ProjectStore(db_path) as store:
        proj = store.get_or_create_project(workspace)
        ctrl, loop, _orch, _ctx, _gate = _build_repl_stack(
            workspace=workspace,
            store=store,
            project_id=proj.project_id,
            hub=hub,
            llm=llm,
            policy=ReplApprovalPolicy(prompt_fn=deny_prompt),
            trace_path=tmp_path / "trace_repl.jsonl",
        )
        req = AuditTaskRequest(
            audit_target=str(workspace),
            operation_mode=OperationMode.REPL,
        )

        # Bare /run returns usage instead of Unknown command
        bare_run = await ctrl.handle_repl_command(req, "/run")
        assert bare_run.command == "/run"
        assert "Usage:" in bare_run.output

        # /scope without args -> prints current scope; with args -> sets scope & runs turn
        empty_scope = await ctrl.handle_repl_command(req, "/scope")
        assert empty_scope.data["scope"] == []
        set_scope = await ctrl.handle_repl_command(req, "/scope src/Vault.sol")
        assert set_scope.data["scope"] == ["src/Vault.sol"]
        assert len(hub.calls) == 1
        assert hub.calls[0][0] == "fs.read_file"

        # /hypo add & /hypo list
        add_res = await ctrl.handle_repl_command(
            req,
            "/hypo add REENTRANCY src/Vault.sol withdraw -- Callback before state update",
        )
        hyp_id = add_res.data["hypothesis_id"]
        list_res = await ctrl.handle_repl_command(req, "/hypo list")
        assert hyp_id in list_res.output

        # /run read-only tool succeeds; /run side-effect tool is DENIED when user presses N
        slither_args = json.dumps({"file": "src/Vault.sol", "hypothesis_id": hyp_id})
        ro_run = await ctrl.handle_repl_command(req, f"/run slither.analyze_project {slither_args}")
        assert "ok" in ro_run.output
        assert len(hub.calls) == 2

        foundry_args = json.dumps({"file": "src/Vault.sol", "hypothesis_id": hyp_id})
        denied_run = await ctrl.handle_repl_command(req, f"/run foundry.run_test {foundry_args}")
        assert denied_run.data["denied"] is True
        assert "DENIED" in denied_run.output
        assert len(hub.calls) == 2  # NOT executed!

        # Interactive REPL run(): /verify -> N (DENIED) -> re-plan turn -> /status -> /report
        inputs = iter(
            [
                f"/verify {hyp_id}",
                "Re-plan using read-only check instead",
                "/status",
                "/report",
            ]
        )
        outputs: list[str] = []
        session_out = await ctrl.run(
            req,
            input_fn=lambda _p: next(inputs),
            output_fn=outputs.append,
        )

        assert session_out.status == SessionStatus.COMPLETED
        assert loop.state.current_phase == AuditPhase.REPORT
        assert "foundry.run_test" in prompt_calls
        # Foundry side-effect tool was NEVER executed in hub!
        assert all(name != "foundry.run_test" for name, _ in hub.calls)
        # Re-plan turn received the DENIED feedback in its prompt
        assert "DENIED" in llm.seen_messages[2]
        assert any("phase=" in line for line in outputs)
        assert any("Report finalized:" in line for line in outputs)


async def test_repeated_denials_in_loop_hit_safe_limit_without_infinite_loop(
    tmp_path: Path,
) -> None:
    """If LLM repeatedly proposes a DENIED action, start_audit stops at DENIED_REPLAN_LIMIT."""
    workspace = tmp_path / "loop_guard"
    _create_smoke_vault_fixture(workspace)
    db_path = tmp_path / "memory" / "guard.sqlite"

    hub = _MockReplHub(poc_passes=True)
    # LLM stubbornly proposes side-effect foundry.run_test 10 times in a row
    llm = _ScriptedLlm(
        [
            {
                "text": f"Attempt {i}",
                "tool_calls": [
                    {
                        "id": f"deny-{i}",
                        "name": "foundry.run_test",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            }
            for i in range(10)
        ]
    )

    with ProjectStore(db_path) as store:
        proj = store.get_or_create_project(workspace)
        _ctrl, loop, _orch, _ctx, _gate = _build_repl_stack(
            workspace=workspace,
            store=store,
            project_id=proj.project_id,
            hub=hub,
            llm=llm,
            policy=ReplApprovalPolicy(prompt_fn=lambda _s, _t: "N"),
            trace_path=tmp_path / "trace_guard.jsonl",
        )
        req = AuditTaskRequest(
            audit_target=str(workspace),
            operation_mode=OperationMode.AUTONOMOUS,
            budget_config=BudgetConfig(max_steps=20, max_plan_retries=3),
        )

        # Put loop directly into VERIFY with an open hypothesis so foundry.run_test is proposed
        from veriagent.schemas import VulnerabilityHypothesis, VulnerabilityType

        store.save_hypothesis(
            proj.project_id,
            req.audit_id,
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.REENTRANCY,
                target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                trigger_condition="External call before state update",
            ),
        )
        # Allow foundry.run_test in SCOPING for this test so start_audit hits denial immediately
        hub._specs["foundry.run_test"].meta.phases.append(AuditPhase.SCOPING)

        out = await loop.start_audit(req)
        assert out.status == SessionStatus.PARTIAL_STOPPED
        assert out.termination_reason == "DENIED_REPLAN_LIMIT"
        assert len(hub.calls) == 0  # Denied action was NEVER executed
        assert len(llm.seen_messages) == 3  # Bounded by max_plan_retries=3
