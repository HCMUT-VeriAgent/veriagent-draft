"""End-to-end AgentLoop integration tests (SCOPING -> REPORT & BudgetConfig, ADR D2-D7)."""

from pathlib import Path
from typing import Any

from veriagent.cli.policies import AutonomousPolicy
from veriagent.core.agent_loop import AgentLoop
from veriagent.core.context_manager import ContextManager
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.orchestrator import Orchestrator
from veriagent.core.planner import Planner
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.schemas import (
    AuditPhase,
    AuditTaskRequest,
    BudgetConfig,
    CodeLocation,
    ExecutionResult,
    HypothesisStatus,
    OperationMode,
    SessionStatus,
    Severity,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VerificationLevel,
)


class _ScriptedMcpHub:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self._specs = {s.full_name: s for s in specs}
        self.calls: list[str] = []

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
        self.calls.append(full_name)
        srv, tool = full_name.split(".", 1)
        spec = self._specs[full_name]

        if spec.meta.capability == ToolCapability.ONCHAIN:
            run = ToolRun(
                server=srv,
                tool=tool,
                tool_version="0.1.0",
                args_hash="h",
                workspace_epoch=workspace_epoch,
                hypothesis_id=hypothesis_id,
                status=ToolRunStatus.NOT_APPLICABLE,
                not_applicable_reason="No OnchainTarget configured",
                summary="Not applicable",
            )
            return ExecutionResult(
                execution_id=f"EXE-{len(self.calls)}",
                step_id="STP-1",
                tool_name=full_name,
                status=ToolRunStatus.NOT_APPLICABLE,
                tool_run=run,
                output=ToolOutput(data={"status": "not_applicable"}),
            )

        payload: dict[str, Any] = {"status": "ok"}
        if spec.meta.capability == ToolCapability.STRUCTURE:
            payload["reachable_from_public"] = True
        elif spec.meta.capability == ToolCapability.STATIC:
            payload["findings"] = [{"detector": "reentrancy", "line": 15}]
            payload["line_verified"] = True
        elif spec.meta.capability == ToolCapability.DYNAMIC:
            payload["passed"] = True
            payload["poc_lint_passed"] = True

        loc = CodeLocation(file=str(arguments.get("file", "src/Vault.sol")), function="withdraw")
        run = ToolRun(
            server=srv,
            tool=tool,
            tool_version="0.1.0",
            args_hash="h",
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            target_location=loc,
            status=ToolRunStatus.OK,
            summary=f"ok:{full_name}",
        )
        return ExecutionResult(
            execution_id=f"EXE-{len(self.calls)}",
            step_id="STP-1",
            tool_name=full_name,
            status=ToolRunStatus.OK,
            tool_run=run,
            output=ToolOutput(data=payload),
        )


class _E2EReasoning:
    """Drives SCOPING -> RECON (with premature exit probe) -> HYPOTHESIS -> VERIFY -> REPORT."""

    def __init__(self) -> None:
        self.turn = 0
        self.feedbacks: list[str] = []

    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.turn += 1
        user_msg = str(messages[0]["content"])
        self.feedbacks.append(user_msg)
        usage = {"input_tokens": 200, "output_tokens": 50, "total_tokens": 250, "cost_usd": 0.005}

        # Turn 1: SCOPING -> list scope and transition to RECON
        if "Current Phase: SCOPING" in user_msg:
            return {
                "text": "Scoping project",
                "tool_calls": [
                    {"id": "1", "name": "alpha.scope", "arguments": {"file": "src/Vault.sol"}},
                    {
                        "id": "2",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "RECON", "rationale": "done"},
                    },
                ],
                "usage": usage,
            }

        # Turn 2: RECON -> run ONLY alpha.map and prematurely request transition (MUST BE BLOCKED!)
        if (
            "Current Phase: RECON" in user_msg
            and "remaining required tools: beta.scan" not in user_msg
        ):
            return {
                "text": "Try exiting RECON early",
                "tool_calls": [
                    {"id": "3", "name": "alpha.map", "arguments": {"file": "src/Vault.sol"}},
                    {
                        "id": "4",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "HYPOTHESIS", "rationale": "early"},
                    },
                ],
                "usage": usage,
            }

        # Turn 3: RECON -> run remaining beta.scan and transition
        if "Current Phase: RECON" in user_msg:
            return {
                "text": "Completing RECON",
                "tool_calls": [
                    {"id": "5", "name": "beta.scan", "arguments": {"file": "src/Vault.sol"}},
                    {
                        "id": "6",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "HYPOTHESIS", "rationale": "all recon done"},
                    },
                ],
                "usage": usage,
            }

        # Turn 4: HYPOTHESIS -> propose 1 vulnerability hypothesis
        if "Current Phase: HYPOTHESIS" in user_msg:
            return {
                "text": "Proposing reentrancy hypothesis",
                "tool_calls": [
                    {
                        "id": "7",
                        "name": "propose_hypotheses",
                        "arguments": {
                            "hypotheses": [
                                {
                                    "vulnerability_type": "REENTRANCY",
                                    "target_location": {
                                        "file": "src/Vault.sol",
                                        "contract": "Vault",
                                        "function": "withdraw",
                                    },
                                    "trigger_condition": "External call before state update",
                                }
                            ]
                        },
                    },
                    {
                        "id": "8",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "VERIFY", "rationale": "verify"},
                    },
                ],
                "usage": usage,
            }

        # Turn 5 (VERIFY part 1): stage 1 structure tool (STATIC beta.query excluded in VERIFY)
        if (
            "Current Phase: VERIFY" in user_msg
            and "stage 1" not in user_msg
            and "gamma.poc" not in user_msg
            and self.turn == 5
        ):
            sent_tool_names = {str(t["name"]) for t in tools}
            assert "beta.query" not in sent_tool_names
            return {
                "text": "Run stage 1 verify tool",
                "tool_calls": [
                    {"id": "9", "name": "alpha.trace", "arguments": {"file": "src/Vault.sol"}},
                ],
                "usage": usage,
            }

        # Turn 6 (VERIFY part 2): stage 3 dynamic tool (side-effect -> breaks to re-plan)
        if "Current Phase: VERIFY" in user_msg and self.turn == 6:
            return {
                "text": "Run stage 3 dynamic PoC",
                "tool_calls": [
                    {"id": "11", "name": "gamma.poc", "arguments": {"file": "src/Vault.sol"}},
                ],
                "usage": usage,
            }

        # Turn 7 (VERIFY part 3): stage 4 returns not_applicable -> coverage complete!
        return {
            "text": "Run stage 4 onchain check",
            "tool_calls": [
                {"id": "12", "name": "delta.chain", "arguments": {"file": "src/Vault.sol"}},
            ],
            "usage": usage,
        }


def _e2e_specs() -> list[ToolSpec]:
    return [
        ToolSpec(
            server="alpha",
            name="scope",
            full_name="alpha.scope",
            description="Scope project",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING], capability=ToolCapability.STRUCTURE, stage=1
            ),
        ),
        ToolSpec(
            server="alpha",
            name="map",
            full_name="alpha.map",
            description="Recon structure",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STRUCTURE, stage=1),
        ),
        ToolSpec(
            server="beta",
            name="scan",
            full_name="beta.scan",
            description="Recon static",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="alpha",
            name="trace",
            full_name="alpha.trace",
            description="Verify trace",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STRUCTURE, stage=1),
        ),
        ToolSpec(
            server="beta",
            name="query",
            full_name="beta.query",
            description="Verify static query",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="gamma",
            name="poc",
            full_name="gamma.poc",
            description="Verify dynamic PoC",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.DYNAMIC, stage=3),
        ),
        ToolSpec(
            server="delta",
            name="chain",
            full_name="delta.chain",
            description="Verify onchain",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.ONCHAIN, stage=4),
        ),
    ]


async def test_full_scoping_to_report_autonomous_audit(tmp_path: Path) -> None:
    hub = _ScriptedMcpHub(_e2e_specs())
    reasoning = _E2EReasoning()
    trace = TraceLogger(tmp_path / "trace.jsonl")

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, trace_logger=trace, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
            trace_logger=trace,
        )

        out = await loop.start_audit(
            AuditTaskRequest(
                audit_target=str(tmp_path),
                operation_mode=OperationMode.AUTONOMOUS,
            )
        )

        assert out.status == SessionStatus.COMPLETED
        assert loop.state.current_phase == AuditPhase.REPORT
        assert any("remaining required tools: beta.scan" in msg for msg in reasoning.feedbacks)

        assert len(out.findings) == 1
        finding = out.findings[0]
        assert finding.status == HypothesisStatus.CONFIRMED
        assert finding.verification_level == VerificationLevel.L3
        assert finding.severity == Severity.CRITICAL
        assert len(finding.evidence_ids) >= 1
        assert out.execution_summary["total_tokens"] == 7 * 250
        assert len(trace.read_events()) >= 6


async def test_budget_limit_stops_cleanly_and_marks_unverified(tmp_path: Path) -> None:
    hub = _ScriptedMcpHub(_e2e_specs())
    reasoning = _E2EReasoning()

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
        )

        out = await loop.start_audit(
            AuditTaskRequest(
                audit_target=str(tmp_path),
                budget_config=BudgetConfig(max_steps=4),
            )
        )
        assert out.status == SessionStatus.PARTIAL_STOPPED
        assert "BUDGET_EXCEEDED" in out.termination_reason
        assert out.execution_summary["executed_steps"] <= 4


async def test_scoping_auto_advances_on_text_only_and_verify_nudges_readonly_loop(
    tmp_path: Path,
) -> None:
    specs = [
        *_e2e_specs(),
        ToolSpec(
            server="builder",
            name="compile_check",
            full_name="builder.compile_check",
            description="Non-read-only STRUCTURE compile tool that does not edit .sol files",
            input_schema={
                "type": "object",
                "properties": {"project_root": {"type": "string"}},
                "required": ["project_root"],
            },
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
        ToolSpec(
            server="gamma",
            name="create_test",
            full_name="gamma.create_test",
            description="Write minimal PoC test file",
            input_schema={
                "type": "object",
                "properties": {
                    "hypothesis_id": {"type": "string"},
                    "test_code": {"type": "string"},
                },
                "required": ["hypothesis_id", "test_code"],
            },
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.VERIFY],
                capability=ToolCapability.DYNAMIC,
                stage=3,
            ),
        ),
    ]
    hub = _ScriptedMcpHub(specs)

    class _StallThenNudgeReasoning:
        def __init__(self) -> None:
            self.seen_messages: list[str] = []
            self.verify_tool_lists: list[list[str]] = []
            self.scoping_turns = 0
            self.verify_turns = 0

        async def generate_with_tools(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
        ) -> dict[str, Any]:
            user_msg = str(messages[0]["content"])
            self.seen_messages.append(user_msg)
            if "Current Phase: SCOPING" in user_msg:
                self.scoping_turns += 1
                if self.scoping_turns == 1:
                    return {
                        "text": "Running scope",
                        "tool_calls": [
                            {
                                "id": "s1",
                                "name": "alpha.scope",
                                "arguments": {"file": "src/Vault.sol"},
                            }
                        ],
                    }
                # Always return plain text without tool_calls -> triggers SCOPING auto-advance
                return {"text": "Scoping summary only, no tool call.", "tool_calls": []}

            if "Current Phase: VERIFY" in user_msg:
                self.verify_turns += 1
                self.verify_tool_lists.append([str(t["name"]) for t in tools])
                if self.verify_turns == 2:
                    # STRUCTURE tool with read_only_hint=False MUST NOT reset non-PoC counter
                    return {
                        "text": "Compiling again",
                        "tool_calls": [
                            {
                                "id": "v2",
                                "name": "builder.compile_check",
                                "arguments": {"project_root": "."},
                            }
                        ],
                    }
                if self.verify_turns <= 3:
                    return {
                        "text": "Reading again",
                        "tool_calls": [
                            {
                                "id": f"v{self.verify_turns}",
                                "name": "alpha.trace",
                                "arguments": {"file": f"src/F{self.verify_turns}.sol"},
                            }
                        ],
                    }
                # Turn 4 (after >= 3 non-PoC steps): forced PoC tool list active
                return {
                    "text": "Writing PoC now",
                    "tool_calls": [
                        {
                            "id": "v4",
                            "name": "gamma.create_test",
                            "arguments": {
                                "hypothesis_id": "HYP-1",
                                "test_code": "contract T {}",
                            },
                        }
                    ],
                }
            return {"text": "noop", "tool_calls": []}

    reasoning = _StallThenNudgeReasoning()
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub, max_plan_retries=0)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
        )

        # Turn 1: executes alpha.scope in SCOPING
        t1 = await loop.run_single_turn("AUD-AUTO", BudgetConfig())
        assert t1.steps_executed == 1
        assert loop.state.current_phase == AuditPhase.SCOPING

        # Turn 2: LLM returns text-only -> SCOPING auto-advances to RECON
        t2 = await loop.run_single_turn("AUD-AUTO", BudgetConfig())
        assert t2.phase_transitioned_to == AuditPhase.RECON
        assert loop.state.current_phase == AuditPhase.RECON

        # Verify L5 nudge after >= 3 non-PoC steps (including STRUCTURE compile_check) in VERIFY
        from veriagent.schemas import VulnerabilityHypothesis, VulnerabilityType

        hyp = VulnerabilityHypothesis(
            vulnerability_type=VulnerabilityType.REENTRANCY,
            target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
            trigger_condition="External call before state update",
        )
        store.save_hypothesis(proj.project_id, "AUD-AUTO", hyp)
        loop.set_phase(AuditPhase.VERIFY)

        fb: str | None = None
        for _ in range(3):
            turn_out = await loop.run_single_turn(
                "AUD-AUTO",
                BudgetConfig(),
                execution_feedback=fb,
            )
            fb = turn_out.feedback

        assert fb is not None
        assert "VERIFY action required" in fb
        assert "gamma.create_test(required: hypothesis_id, test_code)" in fb
        assert "gamma.poc" in fb

        # Turn 4 in VERIFY: available_tools filtered to ONLY DYNAMIC/FUZZ (read_only_hint=False)
        # + request_phase_transition (no STATIC beta.query, no read-only alpha.trace/delta.chain)
        t4_verify = await loop.run_single_turn(
            "AUD-AUTO",
            BudgetConfig(),
            execution_feedback=fb,
        )
        assert t4_verify.steps_executed == 1
        assert "beta.query" not in reasoning.verify_tool_lists[0]
        assert reasoning.verify_tool_lists[3] == [
            "gamma.poc",
            "gamma.create_test",
            "request_phase_transition",
        ]


async def test_recon_step_cap_compacts_history_and_scope_prioritizes_targets(
    tmp_path: Path,
) -> None:
    """Verify RECON cap advances to HYPOTHESIS and --scope prioritizes matching targets."""
    from veriagent.schemas import VulnerabilityHypothesis, VulnerabilityType

    specs = _e2e_specs()
    hub = _ScriptedMcpHub(specs)

    class _ScopeReasoning:
        def __init__(self) -> None:
            self.seen_prompts: list[str] = []
            self.turn = 0

        async def generate_with_tools(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
        ) -> dict[str, Any]:
            self.turn += 1
            prompt = str(messages[0]["content"])
            self.seen_prompts.append(prompt)
            usage = {"input_tokens": 50, "output_tokens": 20, "total_tokens": 70, "cost_usd": 0.001}

            if "Current Phase: SCOPING" in prompt:
                return {
                    "text": "Scope target",
                    "tool_calls": [
                        {
                            "id": f"s-{self.turn}",
                            "name": "alpha.scope",
                            "arguments": {"file": "src/WellUpgradeable.sol"},
                        },
                        {
                            "id": f"st-{self.turn}",
                            "name": "request_phase_transition",
                            "arguments": {"target_phase": "RECON", "rationale": "Scoped"},
                        },
                    ],
                    "usage": usage,
                }

            if "Current Phase: RECON" in prompt:
                # Repeatedly call alpha.map with distinct files to hit the RECON step cap of 2
                return {
                    "text": "Recon step",
                    "tool_calls": [
                        {
                            "id": f"r-{self.turn}",
                            "name": "alpha.map",
                            "arguments": {"file": f"src/File{self.turn}.sol"},
                        }
                    ],
                    "usage": usage,
                }

            if "Current Phase: HYPOTHESIS" in prompt:
                return {
                    "text": "Move to VERIFY",
                    "tool_calls": [
                        {
                            "id": f"ht-{self.turn}",
                            "name": "request_phase_transition",
                            "arguments": {"target_phase": "VERIFY", "rationale": "Ready"},
                        }
                    ],
                    "usage": usage,
                }

            return {
                "text": "Stop",
                "tool_calls": [
                    {
                        "id": f"v-{self.turn}",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "REPORT", "rationale": "Done"},
                    }
                ],
                "usage": usage,
            }

    reasoning = _ScopeReasoning()
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        # Seed two OPEN hypotheses: out-of-scope Well.sol FIRST, in-scope WellUpgradeable.sol SECOND
        hyp_parent = store.save_hypothesis(
            proj.project_id,
            "AUD-SCOPE",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.LOGIC_ERROR,
                target_location=CodeLocation(
                    file="src/Well.sol", contract="Well", function="swapFrom"
                ),
                trigger_condition="Parent contract issue",
            ),
        )
        hyp_scoped = store.save_hypothesis(
            proj.project_id,
            "AUD-SCOPE",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.ACCESS_CONTROL,
                target_location=CodeLocation(
                    file="src/WellUpgradeable.sol",
                    contract="WellUpgradeable",
                    function="init",
                ),
                trigger_condition="Unprotected initializer in upgradeable well",
            ),
        )

        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
        )

        # 1. Verify _select_active_hypothesis picks in-scope WellUpgradeable.sol BEFORE Well.sol
        selected = loop._select_active_hypothesis(
            BudgetConfig(),
            None,
            audit_id="AUD-SCOPE",
            scope=["src/WellUpgradeable.sol"],
        )
        assert selected is not None
        assert selected.hypothesis_id == hyp_scoped.hypothesis_id
        assert selected.hypothesis_id != hyp_parent.hypothesis_id

        # 2. Verify RECON cap=2 stops RECON at 2 steps, advances to HYPOTHESIS, and injects scope
        budget = BudgetConfig(max_steps=20, max_tokens=600_000)
        budget.max_steps_per_phase[AuditPhase.RECON] = 2
        out = await loop.start_audit(
            AuditTaskRequest(
                audit_id="AUD-SCOPE-CAP",
                audit_target=str(tmp_path),
                scope=["src/WellUpgradeable.sol"],
                budget_config=budget,
            )
        )
        assert out.execution_summary["phase_steps"].get("RECON") == 2
        assert any(
            "Target Scope (STRICT PRIORITY): src/WellUpgradeable.sol" in p
            for p in reasoning.seen_prompts
        )
        assert any("Phase RECON step cap (2) reached" in p for p in reasoning.seen_prompts)


async def test_scoping_bootstrap_and_hypothesis_auto_transition_save_llm_turns(
    tmp_path: Path,
) -> None:
    """Verify P1-1 deterministic SCOPING bootstrap (0 LLM calls) & HYPOTHESIS auto-transition."""
    specs = [
        ToolSpec(
            server="alpha",
            name="list_files",
            full_name="alpha.list_files",
            description="List files",
            input_schema={"type": "object", "properties": {"root_dir": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING], capability=ToolCapability.STRUCTURE, stage=1
            ),
        ),
        ToolSpec(
            server="alpha",
            name="read_src",
            full_name="alpha.read_src",
            description="Read file",
            input_schema={
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["file_path"],
            },
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING, AuditPhase.HYPOTHESIS],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
        ToolSpec(
            server="builder",
            name="check_build",
            full_name="builder.check_build",
            description="Compile project",
            input_schema={
                "type": "object",
                "properties": {"project_root": {"type": "string"}},
                "required": ["project_root"],
            },
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING], capability=ToolCapability.STRUCTURE, stage=1
            ),
        ),
        ToolSpec(
            server="beta",
            name="static_scan",
            full_name="beta.static_scan",
            description="Static scan",
            input_schema={
                "type": "object",
                "properties": {
                    "target_path": {"type": "string"},
                    "scope_files": {"type": "array"},
                },
            },
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="gamma",
            name="exec_poc",
            full_name="gamma.exec_poc",
            description="Run dynamic PoC",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.DYNAMIC, stage=3),
        ),
    ]

    class _BootstrapHub(_ScriptedMcpHub):
        async def call_tool(
            self,
            full_name: str,
            arguments: dict[str, Any],
            *,
            hypothesis_id: str | None = None,
            workspace_epoch: int = 0,
            timeout_override_s: float | None = None,
        ) -> ExecutionResult:
            res = await super().call_tool(
                full_name,
                arguments,
                hypothesis_id=hypothesis_id,
                workspace_epoch=workspace_epoch,
                timeout_override_s=timeout_override_s,
            )
            if full_name == "alpha.list_files" and res.output is not None:
                res.output.data.update(
                    {
                        "project_root": str(tmp_path),
                        "solidity_files": ["src/WellUpgradeable.sol", "src/Other.sol"],
                        "pragmas": ["^0.8.20"],
                    }
                )
            elif full_name == "alpha.read_src" and res.output is not None:
                res.output.data.update(
                    {
                        "file": arguments.get("file_path", "src/WellUpgradeable.sol"),
                        "content": "contract WellUpgradeable {}",
                    }
                )
            elif full_name == "builder.check_build" and res.output is not None:
                res.output.data.update({"compiled": True})
            return res

    class _MinimalReasoning:
        def __init__(self) -> None:
            self.seen_phases: list[str] = []

        async def generate_with_tools(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
        ) -> dict[str, Any]:
            msg = str(messages[0]["content"])
            for ph in ("SCOPING", "RECON", "HYPOTHESIS", "VERIFY"):
                if f"Current Phase: {ph}" in msg:
                    self.seen_phases.append(ph)
                    break
            if "Current Phase: RECON" in msg:
                return {
                    "text": "Run static scan",
                    "tool_calls": [
                        {"id": "r1", "name": "beta.static_scan", "arguments": {"target_path": "."}}
                    ],
                }
            if "Current Phase: HYPOTHESIS" in msg:
                # Propose WITHOUT calling request_phase_transition -> must auto-advance to VERIFY!
                return {
                    "text": "Proposing hypothesis",
                    "tool_calls": [
                        {
                            "id": "h1",
                            "name": "propose_hypotheses",
                            "arguments": {
                                "hypotheses": [
                                    {
                                        "vulnerability_type": "ACCESS_CONTROL",
                                        "target_location": {
                                            "file": "src/WellUpgradeable.sol",
                                            "contract": "WellUpgradeable",
                                            "function": "upgradeTo",
                                        },
                                        "trigger_condition": "Unprivileged upgrade",
                                    }
                                ]
                            },
                        }
                    ],
                }
            return {
                "text": "Verify PoC",
                "tool_calls": [
                    {
                        "id": "v1",
                        "name": "gamma.exec_poc",
                        "arguments": {"file": "src/WellUpgradeable.sol"},
                    }
                ],
            }

    hub = _BootstrapHub(specs)
    reasoning = _MinimalReasoning()
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
            bootstrap_scoping=True,
        )
        out = await loop.start_audit(
            AuditTaskRequest(
                audit_id="AUD-BOOT",
                audit_target=str(tmp_path),
                scope=["src/WellUpgradeable.sol"],
            )
        )
        assert out.status == SessionStatus.COMPLETED
        # ZERO LLM calls in SCOPING, and ONLY 1 LLM call in HYPOTHESIS (auto-transitioned!)
        assert "SCOPING" not in reasoning.seen_phases
        assert reasoning.seen_phases == ["RECON", "HYPOTHESIS", "VERIFY"]
        assert hub.calls[:3] == ["alpha.list_files", "alpha.read_src", "builder.check_build"]
        # ContractContext was automatically populated with pragma version from bootstrap
        assert ctx_mgr._contract_context is not None
        assert ctx_mgr._contract_context.solidity_version == "^0.8.20"


async def test_verify_multi_engine_static_corroboration_confirms_l2_when_poc_fails(
    tmp_path: Path,
) -> None:
    """Auto-corroborate >=2 independent static engines in VERIFY -> L2 CONFIRMED on PoC fail."""
    from veriagent.schemas import (
        ExecutionError,
        ExecutionErrorType,
        Impact,
        Likelihood,
    )

    specs = [
        ToolSpec(
            server="alpha",
            name="scope",
            full_name="alpha.scope",
            description="Scope project",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING], capability=ToolCapability.STRUCTURE, stage=1
            ),
        ),
        ToolSpec(
            server="alpha",
            name="trace",
            full_name="alpha.trace",
            description="Structure trace",
            input_schema={
                "type": "object",
                "properties": {"file": {"type": "string"}, "function": {"type": "string"}},
            },
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.RECON, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
        ToolSpec(
            server="eng1",
            name="scan",
            full_name="eng1.scan",
            description="Engine 1 project scan",
            input_schema={"type": "object", "properties": {"target_path": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="eng1",
            name="query",
            full_name="eng1.query",
            description="Engine 1 hypothesis query",
            input_schema={
                "type": "object",
                "properties": {
                    "target_path": {"type": "string"},
                    "file": {"type": "string"},
                    "function": {"type": "string"},
                    "cached_resource_uri": {"type": "string"},
                },
                "required": ["target_path", "file"],
            },
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="eng2",
            name="scan",
            full_name="eng2.scan",
            description="Engine 2 project scan",
            input_schema={"type": "object", "properties": {"target_path": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.RECON], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="eng2",
            name="query",
            full_name="eng2.query",
            description="Engine 2 hypothesis query",
            input_schema={
                "type": "object",
                "properties": {
                    "target_path": {"type": "string"},
                    "file": {"type": "string"},
                    "function": {"type": "string"},
                    "cached_resource_uri": {"type": "string"},
                },
                "required": ["target_path", "file"],
            },
            read_only_hint=True,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.STATIC, stage=2),
        ),
        ToolSpec(
            server="gamma",
            name="poc",
            full_name="gamma.poc",
            description="Dynamic PoC test",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(phases=[AuditPhase.VERIFY], capability=ToolCapability.DYNAMIC, stage=3),
        ),
    ]

    class _MultiEngineFailingPocHub(_ScriptedMcpHub):
        def __init__(self) -> None:
            super().__init__(specs)
            self.call_args: list[tuple[str, dict[str, Any]]] = []

        async def call_tool(
            self,
            full_name: str,
            arguments: dict[str, Any],
            *,
            hypothesis_id: str | None = None,
            workspace_epoch: int = 0,
            timeout_override_s: float | None = None,
        ) -> ExecutionResult:
            self.calls.append(full_name)
            self.call_args.append((full_name, dict(arguments)))
            srv, tool = full_name.split(".", 1)
            loc = CodeLocation(
                file=str(arguments.get("file", "src/Vault.sol")),
                function=str(arguments.get("function", "withdraw")),
            )

            if full_name == "gamma.poc":
                run = ToolRun(
                    server=srv,
                    tool=tool,
                    tool_version="0.1.0",
                    args_hash=f"fail_{len(self.calls)}",
                    workspace_epoch=workspace_epoch,
                    hypothesis_id=hypothesis_id,
                    target_location=loc,
                    status=ToolRunStatus.FAILED,
                    summary="compile error in PoC",
                )
                return ExecutionResult(
                    execution_id=f"EXE-{len(self.calls)}",
                    step_id="STP-1",
                    tool_name=full_name,
                    status=ToolRunStatus.FAILED,
                    tool_run=run,
                    error=ExecutionError(
                        error_code="COMPILE_ERROR",
                        error_type=ExecutionErrorType.BUSINESS,
                        message="compile error in PoC",
                        recoverable=True,
                        is_business_error=True,
                    ),
                )

            uri = f"veriagent://runs/RUN-{srv}/scan.json" if tool == "scan" else None
            payload: dict[str, Any] = {"status": "ok"}
            if srv == "alpha":
                payload.update({"reachable_from_public": True, "guard_blocks_attack": False})
            elif srv in {"eng1", "eng2"}:
                payload.update(
                    {
                        "matched_count": 1,
                        "line_verified": True,
                        "findings": [{"detector": f"{srv}-unchecked-call"}],
                    }
                )
            run = ToolRun(
                server=srv,
                tool=tool,
                tool_version="0.1.0",
                args_hash=f"ok_{len(self.calls)}",
                workspace_epoch=workspace_epoch,
                hypothesis_id=hypothesis_id,
                target_location=loc,
                status=ToolRunStatus.OK,
                resource_uri=uri,
                summary=f"ok:{full_name}",
            )
            return ExecutionResult(
                execution_id=f"EXE-{len(self.calls)}",
                step_id="STP-1",
                tool_name=full_name,
                status=ToolRunStatus.OK,
                tool_run=run,
                output=ToolOutput(data=payload, resource_uri=uri),
            )

    class _L2FallbackReasoning:
        def __init__(self) -> None:
            self.poc_attempts = 0

        async def generate_with_tools(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
        ) -> dict[str, Any]:
            msg = str(messages[0]["content"])
            if "Current Phase: SCOPING" in msg:
                return {
                    "text": "Scope",
                    "tool_calls": [
                        {"id": "1", "name": "alpha.scope", "arguments": {"file": "src/Vault.sol"}},
                        {
                            "id": "2",
                            "name": "request_phase_transition",
                            "arguments": {"target_phase": "RECON", "rationale": "ok"},
                        },
                    ],
                }
            if "Current Phase: RECON" in msg:
                return {
                    "text": "Recon",
                    "tool_calls": [
                        {
                            "id": "3",
                            "name": "alpha.trace",
                            "arguments": {"file": "src/Vault.sol", "function": "withdraw"},
                        },
                        {"id": "4", "name": "eng1.scan", "arguments": {"target_path": "."}},
                        {"id": "5", "name": "eng2.scan", "arguments": {"target_path": "."}},
                    ],
                }
            if "Current Phase: HYPOTHESIS" in msg:
                return {
                    "text": "Propose unchecked call",
                    "tool_calls": [
                        {
                            "id": "6",
                            "name": "propose_hypotheses",
                            "arguments": {
                                "hypotheses": [
                                    {
                                        "vulnerability_type": "UNCHECKED_LOW_LEVEL_CALL",
                                        "target_location": {
                                            "file": "src/Vault.sol",
                                            "contract": "Vault",
                                            "function": "withdraw",
                                        },
                                        "trigger_condition": "Low-level call return value ignored",
                                    }
                                ]
                            },
                        }
                    ],
                }
            # In VERIFY: run alpha.trace for CODE_TRACE once, then fail gamma.poc 3 times
            if self.poc_attempts == 0:
                self.poc_attempts += 1
                return {
                    "text": "Trace withdraw",
                    "tool_calls": [
                        {
                            "id": "7",
                            "name": "alpha.trace",
                            "arguments": {"file": "src/Vault.sol", "function": "withdraw"},
                        }
                    ],
                }
            self.poc_attempts += 1
            return {
                "text": "Try PoC",
                "tool_calls": [
                    {
                        "id": f"p{self.poc_attempts}",
                        "name": "gamma.poc",
                        "arguments": {
                            "file": "src/Vault.sol",
                            "attempt": self.poc_attempts,
                        },
                    }
                ],
            }

    hub = _MultiEngineFailingPocHub()
    reasoning = _L2FallbackReasoning()
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=AutonomousPolicy(),
        )
        out = await loop.start_audit(
            AuditTaskRequest(
                audit_id="AUD-L2-CORR",
                audit_target=str(tmp_path),
            )
        )
        assert out.status == SessionStatus.COMPLETED

        # Both independent static verify query tools ran automatically with RECON cached URIs
        query_calls = {
            name: args for name, args in hub.call_args if name in {"eng1.query", "eng2.query"}
        }
        assert set(query_calls) == {"eng1.query", "eng2.query"}
        assert (
            query_calls["eng1.query"]["cached_resource_uri"]
            == "veriagent://runs/RUN-eng1/scan.json"
        )
        assert (
            query_calls["eng2.query"]["cached_resource_uri"]
            == "veriagent://runs/RUN-eng2/scan.json"
        )

        # Promoted to CONFIRMED L2 (not UNVERIFIED!) despite dynamic PoC failing 3x
        assert len(out.findings) == 1
        finding = out.findings[0]
        assert finding.status == HypothesisStatus.CONFIRMED
        assert finding.verification_level == VerificationLevel.L2
        # Taxonomy-driven risk: UNCHECKED_LOW_LEVEL_CALL at L2 -> MEDIUM x MEDIUM = MEDIUM
        assert finding.impact == Impact.MEDIUM
        assert finding.likelihood == Likelihood.MEDIUM
        assert finding.severity == Severity.MEDIUM
        assert "require(ok" in finding.recommendation or "SafeERC20" in finding.recommendation
        assert not finding.recommendation.startswith("Mitigate ")
