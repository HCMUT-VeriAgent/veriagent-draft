"""Unit tests for Orchestrator caching, workspace_epoch, stuck detection & TraceLogger."""

from pathlib import Path
from typing import Any

from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.mcp_hub import compute_args_hash
from veriagent.core.orchestrator import Orchestrator
from veriagent.memory.project_store import ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.schemas import (
    AuditPhase,
    CodeLocation,
    ExecutionRequest,
    ExecutionResult,
    ToolCapability,
    ToolMeta,
    ToolOutput,
    ToolRun,
    ToolRunStatus,
    ToolSpec,
    VulnerabilityHypothesis,
    VulnerabilityType,
)


class _FakeHub:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self._specs = {s.full_name: s for s in specs}
        self.calls: list[tuple[str, dict[str, Any], int]] = []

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
        self.calls.append((full_name, dict(arguments), workspace_epoch))
        server, tool = full_name.split(".", 1)
        run = ToolRun(
            server=server,
            tool=tool,
            tool_version="0.1.0",
            args_hash=compute_args_hash(arguments),
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            status=ToolRunStatus.OK,
            summary=f"executed {full_name}@{workspace_epoch}",
            duration_ms=12,
        )
        return ExecutionResult(
            execution_id=f"EXE-{len(self.calls)}",
            step_id="STP-1",
            tool_name=full_name,
            status=ToolRunStatus.OK,
            tool_run=run,
            output=ToolOutput(data={"call_no": len(self.calls), "epoch": workspace_epoch}),
            duration_ms=12,
        )


def _specs() -> list[ToolSpec]:
    return [
        ToolSpec(
            server="alpha",
            name="inspect",
            full_name="alpha.inspect",
            description="Read-only structure check",
            input_schema={"type": "object", "properties": {"file_path": {"type": "string"}}},
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.RECON, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
        ToolSpec(
            server="gamma",
            name="mutate",
            full_name="gamma.mutate",
            description="Side-effect write/test tool",
            input_schema={"type": "object", "properties": {"file_path": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.VERIFY],
                capability=ToolCapability.DYNAMIC,
                stage=3,
            ),
        ),
        ToolSpec(
            server="builder",
            name="build_project",
            full_name="builder.build_project",
            description="Compile project without modifying .sol sources",
            input_schema={"type": "object", "properties": {"project_root": {"type": "string"}}},
            read_only_hint=False,
            meta=ToolMeta(
                phases=[AuditPhase.SCOPING, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
    ]


async def test_orchestrator_epoch_cache_stuck_detection_and_trace_logging(tmp_path: Path) -> None:
    hub = _FakeHub(_specs())
    trace_path = tmp_path / "workspaces" / "AUD-1" / "trace.jsonl"
    logger = TraceLogger(trace_path)

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        orch = Orchestrator(hub, store, proj.project_id, trace_logger=logger, stuck_threshold=2)

        req_ro = ExecutionRequest(
            audit_id="AUD-1",
            step_id="STP-1",
            tool_name="alpha.inspect",
            parameters={"file_path": "src/Vault.sol"},
        )

        # Call #1: cache miss -> calls hub once, saves ToolRun + trace
        r1 = await orch.execute(req_ro, current_phase=AuditPhase.RECON)
        assert r1.status == ToolRunStatus.OK
        assert len(hub.calls) == 1
        assert r1.tool_run is not None
        assert r1.tool_run.target_location is not None
        assert r1.tool_run.target_location.file == "src/Vault.sol"

        # Call #2: identical read-only call in epoch 0 -> served from cache + stuck flag set
        r2 = await orch.execute(req_ro, current_phase=AuditPhase.RECON)
        assert r2.status == ToolRunStatus.OK
        assert len(hub.calls) == 1  # NOT called again!
        assert r2.output is not None
        assert r2.output.metadata["cached"] is True
        assert r2.output.metadata["stuck_detected"] is True

        # Call #3: identical call in same epoch -> blocked with STUCK_DUPLICATE_CALL
        r3 = await orch.execute(req_ro, current_phase=AuditPhase.RECON)
        assert r3.status == ToolRunStatus.FAILED
        assert r3.error is not None
        assert r3.error.error_code == "STUCK_DUPLICATE_CALL"

        # Structure compile/build tool does NOT modify src/ or test/ .sol -> epoch stays 0
        r_build = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-1",
                step_id="STP-1B",
                tool_name="builder.build_project",
                parameters={"project_root": "."},
            ),
            current_phase=AuditPhase.SCOPING,
        )
        assert r_build.status == ToolRunStatus.OK
        assert orch.workspace_epoch == 0

        # Mutating call modifying a .sol in test/ increments workspace_epoch 0 -> 1
        r_mut = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-1",
                step_id="STP-2",
                tool_name="gamma.mutate",
                parameters={"file_path": "test/PoC.t.sol"},
            ),
            current_phase=AuditPhase.VERIFY,
        )
        assert r_mut.status == ToolRunStatus.OK
        assert orch.workspace_epoch == 1
        assert len(hub.calls) == 3

        # Read-only call in epoch 1 misses cache and calls hub again
        r4 = await orch.execute(req_ro, current_phase=AuditPhase.RECON)
        assert r4.status == ToolRunStatus.OK
        assert len(hub.calls) == 4
        assert r4.output is not None
        assert r4.output.data["epoch"] == 1

        events = logger.read_events()
        assert len(events) == 6
        assert events[1]["cached"] is True
        assert events[2]["error_code"] == "STUCK_DUPLICATE_CALL"


async def test_orchestrator_enforces_phase_and_stage_order(tmp_path: Path) -> None:
    hub = _FakeHub(_specs())
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        hyp = store.save_hypothesis(
            proj.project_id,
            "AUD-1",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.REENTRANCY,
                target_location=CodeLocation(file="src/Vault.sol"),
                trigger_condition="reenter",
            ),
        )
        gate = CoverageGate(hub, store, proj.project_id)
        orch = Orchestrator(hub, store, proj.project_id, coverage_gate=gate)

        # Tool not permitted in SCOPING
        bad_phase = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-1",
                step_id="STP-1",
                tool_name="gamma.mutate",
                parameters={"file_path": "src/Vault.sol"},
            ),
            current_phase=AuditPhase.SCOPING,
        )
        assert bad_phase.error is not None
        assert bad_phase.error.error_code == "PHASE_NOT_ALLOWED"

        # Stage 3 blocked in VERIFY until Stage 1 runs for hyp
        bad_stage = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-1",
                step_id="STP-2",
                tool_name="gamma.mutate",
                hypothesis_id=hyp.hypothesis_id,
                parameters={"file_path": "src/Vault.sol"},
            ),
            current_phase=AuditPhase.VERIFY,
        )
        assert bad_stage.error is not None
        assert bad_stage.error.error_code == "STAGE_ORDER_VIOLATION"


async def test_isolated_poc_write_preserves_src_cache_and_bumps_poc_epoch_only(
    tmp_path: Path,
) -> None:
    hub = _FakeHub(_specs())
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        orch = Orchestrator(hub, store, proj.project_id, stuck_threshold=3)

        req_src = ExecutionRequest(
            audit_id="AUD-2",
            step_id="STP-1",
            tool_name="alpha.inspect",
            parameters={"file_path": "src/Vault.sol"},
        )
        req_poc = ExecutionRequest(
            audit_id="AUD-2",
            step_id="STP-2",
            tool_name="alpha.inspect",
            parameters={"file_path": "test/veriagent_poc/PoC_HYP-1.t.sol"},
        )

        # Initial reads cache in workspace_epoch=0, poc_epoch=0
        r_src1 = await orch.execute(req_src, current_phase=AuditPhase.VERIFY)
        assert r_src1.status == ToolRunStatus.OK
        r_poc1 = await orch.execute(req_poc, current_phase=AuditPhase.VERIFY)
        assert r_poc1.status == ToolRunStatus.OK
        assert len(hub.calls) == 2

        # Writing isolated PoC under test/veriagent_poc/ bumps ONLY poc_epoch (not workspace_epoch)
        r_write = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-2",
                step_id="STP-3",
                tool_name="gamma.mutate",
                parameters={"file_path": "test/veriagent_poc/PoC_HYP-1.t.sol"},
            ),
            current_phase=AuditPhase.VERIFY,
        )
        assert r_write.status == ToolRunStatus.OK
        assert orch.workspace_epoch == 0
        assert orch.poc_epoch == 1
        assert len(hub.calls) == 3

        # src/Vault.sol STILL hits cache (no redundant hub call!)
        r_src2 = await orch.execute(req_src, current_phase=AuditPhase.VERIFY)
        assert r_src2.output is not None
        assert r_src2.output.metadata["cached"] is True
        assert len(hub.calls) == 3

        # Reading test/veriagent_poc/PoC_HYP-1.t.sol misses cache because poc_epoch bumped
        r_poc2 = await orch.execute(req_poc, current_phase=AuditPhase.VERIFY)
        assert r_poc2.output is not None
        assert r_poc2.output.metadata.get("cached") is not True
        assert len(hub.calls) == 4


async def test_cross_hypothesis_cache_hit_binds_tool_run_without_false_stuck(
    tmp_path: Path,
) -> None:
    hub = _FakeHub(_specs())
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        h1 = store.save_hypothesis(
            proj.project_id,
            "AUD-X",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.REENTRANCY,
                target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                trigger_condition="reenter",
            ),
        )
        h2 = store.save_hypothesis(
            proj.project_id,
            "AUD-X",
            VulnerabilityHypothesis(
                vulnerability_type=VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
                target_location=CodeLocation(file="src/Vault.sol", function="withdraw"),
                trigger_condition="unchecked call",
            ),
        )
        orch = Orchestrator(hub, store, proj.project_id, stuck_threshold=2)

        r1 = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-X",
                step_id="STP-1",
                tool_name="alpha.inspect",
                parameters={"file_path": "src/Vault.sol"},
                hypothesis_id=h1.hypothesis_id,
            ),
            current_phase=AuditPhase.VERIFY,
        )
        assert r1.status == ToolRunStatus.OK
        assert len(hub.calls) == 1

        # Second hypothesis queries identical args -> cache hit, 0 extra hub calls,
        # bound to h2, and NOT flagged as stuck!
        r2 = await orch.execute(
            ExecutionRequest(
                audit_id="AUD-X",
                step_id="STP-2",
                tool_name="alpha.inspect",
                parameters={"file_path": "src/Vault.sol"},
                hypothesis_id=h2.hypothesis_id,
            ),
            current_phase=AuditPhase.VERIFY,
        )
        assert r2.status == ToolRunStatus.OK
        assert len(hub.calls) == 1
        assert r2.output is not None
        assert r2.output.metadata["cached"] is True
        assert r2.output.metadata["stuck_detected"] is False
        assert r2.tool_run is not None
        assert r2.tool_run.hypothesis_id == h2.hypothesis_id
        assert r2.tool_run.run_id != (r1.tool_run.run_id if r1.tool_run else None)

        h2_runs = store.list_tool_runs(
            proj.project_id, audit_id="AUD-X", hypothesis_id=h2.hypothesis_id
        )
        assert len(h2_runs) == 1
        assert h2_runs[0].full_tool_name == "alpha.inspect"
