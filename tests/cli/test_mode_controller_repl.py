"""Unit tests for ModeController, ApprovalPolicies, REPL commands, and DENIED re-plan."""

from pathlib import Path
from typing import Any

from veriagent.cli import AutonomousPolicy, ModeController, ReplApprovalPolicy
from veriagent.cli.main import build_parser
from veriagent.core.agent_loop import AgentLoop
from veriagent.core.context_manager import ContextManager
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.interfaces import IApprovalPolicy
from veriagent.core.orchestrator import Orchestrator
from veriagent.core.planner import Planner
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.schemas import (
    ApprovalStatus,
    AuditPhase,
    AuditTaskRequest,
    CodeLocation,
    ExecutionResult,
    OperationMode,
    PlanStep,
    SessionStatus,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
)


class _FakeHub:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self._specs = {s.full_name: s for s in specs}
        self.calls: list[tuple[str, dict[str, Any]]] = []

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
        run = ToolRun(
            server=srv,
            tool=tool,
            tool_version="0.1.0",
            args_hash="h",
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            target_location=CodeLocation(file=arguments.get("file", "src/Vault.sol")),
            status=ToolRunStatus.OK,
            summary=f"ran {full_name}",
        )
        return ExecutionResult(
            execution_id=f"EXE-{len(self.calls)}",
            step_id="STP-1",
            tool_name=full_name,
            status=ToolRunStatus.OK,
            tool_run=run,
            output=ToolOutput(data={"passed": True, "poc_lint_passed": True}),
            duration_ms=5,
        )


class _ScriptedReasoning:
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
        return self._replies.pop(0)


def _specs() -> list[ToolSpec]:
    return [
        ToolSpec(
            server="alpha",
            name="inspect",
            full_name="alpha.inspect",
            description="Read-only check",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING, AuditPhase.RECON, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
        ToolSpec(
            server="gamma",
            name="write_exec",
            full_name="gamma.write_exec",
            description="Side-effect verify",
            input_schema={"type": "object", "properties": {"file": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.VERIFY],
                capability=ToolCapability.DYNAMIC,
                stage=3,
            ),
        ),
    ]


async def test_approval_policies() -> None:
    specs = _specs()
    ro_spec, rw_spec = specs[0], specs[1]
    step = PlanStep(description="demo", tool_name=rw_spec.full_name, parameters={})

    auto = AutonomousPolicy()
    assert isinstance(auto, IApprovalPolicy)
    assert (await auto.approve(step, rw_spec)).status == ApprovalStatus.APPROVED

    # ReplApprovalPolicy auto-approves read-only without prompting
    prompted = False

    def prompt_deny(_step: PlanStep, _spec: ToolSpec) -> str:
        nonlocal prompted
        prompted = True
        return "n: unsafe side effect"

    repl_deny = ReplApprovalPolicy(prompt_fn=prompt_deny)
    assert (await repl_deny.approve(step, ro_spec)).status == ApprovalStatus.APPROVED
    assert prompted is False

    denied = await repl_deny.approve(step, rw_spec)
    assert prompted is True
    assert denied.status == ApprovalStatus.DENIED
    assert denied.feedback == "unsafe side effect"


async def test_repl_commands_and_denied_replan_flow(tmp_path: Path) -> None:
    specs = _specs()
    hub = _FakeHub(specs)
    trace = TraceLogger(tmp_path / "trace.jsonl")

    # Turn 1 (after /verify): LLM proposes side-effect gamma.write_exec -> DENIED by user
    # Turn 2 (next instruction): LLM receives DENIED feedback and switches to alpha.inspect
    reasoning = _ScriptedReasoning(
        [
            {
                "text": "Try side-effect tool",
                "tool_calls": [
                    {
                        "id": "1",
                        "name": "gamma.write_exec",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            },
            {
                "text": "Fallback to read-only inspection",
                "tool_calls": [
                    {
                        "id": "2",
                        "name": "alpha.inspect",
                        "arguments": {"file": "src/Vault.sol"},
                    }
                ],
            },
        ]
    )

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, trace_logger=trace, coverage_gate=gate)
        ctx_mgr = ContextManager(hub, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, hub)
        policy = ReplApprovalPolicy(prompt_fn=lambda _s, _t: "n: do not mutate test dir")
        loop = AgentLoop(
            planner=planner,
            orchestrator=orch,
            coverage_gate=gate,
            verdict_engine=VerdictEngine(),
            context_manager=ctx_mgr,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=policy,
            trace_logger=trace,
        )
        ctrl = ModeController(
            agent_loop=loop,
            orchestrator=orch,
            coverage_gate=gate,
            catalog=hub,
            store=store,
            project_id=proj.project_id,
            approval_policy=policy,
        )
        req = AuditTaskRequest(audit_target=str(tmp_path), operation_mode=OperationMode.REPL)

        # 1. /hypo add & /hypo list
        add_res = await ctrl.handle_repl_command(
            req,
            "/hypo add REENTRANCY src/Vault.sol withdraw -- Callback before balance update",
        )
        hyp_id = add_res.data["hypothesis_id"]
        list_res = await ctrl.handle_repl_command(req, "/hypo list")
        assert hyp_id in list_res.output

        # 2. /run goes through Orchestrator & records ToolRun + trace.jsonl
        run_res = await ctrl.handle_repl_command(
            req,
            f'/run alpha.inspect {{"file": "src/Vault.sol", "hypothesis_id": "{hyp_id}"}}',
        )
        assert "ok" in run_res.output
        assert len(hub.calls) == 1
        assert len(store.list_tool_runs(proj.project_id, hypothesis_id=hyp_id)) == 1
        assert len(trace.read_events()) == 1

        # 3. /run on side-effect tool is also gated by ReplApprovalPolicy
        denied_manual = await ctrl.handle_repl_command(
            req,
            f'/run gamma.write_exec {{"file": "src/Vault.sol", "hypothesis_id": "{hyp_id}"}}',
        )
        assert denied_manual.data.get("denied") is True
        assert len(hub.calls) == 1  # NOT executed!

        # 4. /verify triggers Turn 1 -> gamma.write_exec DENIED -> Turn 2 sees denial feedback
        inputs = iter(
            [f"/verify {hyp_id}", "Use read-only inspection instead", "/status", "/report"]
        )
        outputs: list[str] = []
        session_out = await ctrl.run(
            req,
            input_fn=lambda _prompt: next(inputs),
            output_fn=outputs.append,
        )
        assert session_out.status == SessionStatus.COMPLETED
        assert "do not mutate test dir" in reasoning.seen_messages[1]
        assert any("phase=" in line for line in outputs)


def test_cli_argument_parser() -> None:
    parser = build_parser()
    args = parser.parse_args(["audit", "./contracts", "--mode", "repl", "--max-steps", "25"])
    assert args.subcommand == "audit"
    assert args.target == "./contracts"
    assert args.mode == "repl"
    assert args.max_steps == 25
    assert args.max_tokens == 800_000
    assert args.max_recon_steps == 6
    assert args.max_duration_s == 1800
    assert args.llm_timeout_s == 90.0
    assert args.max_verify_steps is None
    assert args.no_bootstrap_scoping is False
    assert args.no_build_cache is False

    custom = parser.parse_args(
        [
            "audit",
            "./repo",
            "--scope",
            "src/WellUpgradeable.sol",
            "--max-tokens",
            "600000",
            "--max-recon-steps",
            "4",
            "--max-verify-steps",
            "65",
            "--max-duration-s",
            "2400",
            "--llm-timeout-s",
            "120",
            "--no-bootstrap-scoping",
            "--no-build-cache",
        ]
    )
    assert custom.scope == ["src/WellUpgradeable.sol"]
    assert custom.max_tokens == 600_000
    assert custom.max_recon_steps == 4
    assert custom.max_verify_steps == 65
    assert custom.max_duration_s == 2400
    assert custom.llm_timeout_s == 120.0
    assert custom.no_bootstrap_scoping is True
    assert custom.no_build_cache is True
