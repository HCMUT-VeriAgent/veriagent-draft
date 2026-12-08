"""Unit tests for Planner (IPlanning -> PlannerOutput, <=3 step cap, retries, meta-tools)."""

from pathlib import Path
from typing import Any

from veriagent.core.context_manager import ContextManager
from veriagent.core.interfaces import IPlanning
from veriagent.core.planner import Planner
from veriagent.llm.client import LlmClientError
from veriagent.memory.project_store import ProjectStore
from veriagent.schemas import (
    AuditPhase,
    PlanningRequest,
    PlanStatus,
    ToolCapability,
    ToolMeta,
    ToolSpec,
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


class _ScriptedReasoning:
    def __init__(self, responses: list[dict[str, Any] | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "messages": list(messages),
                "tools": list(tools),
            }
        )
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _specs() -> list[ToolSpec]:
    return [
        ToolSpec(
            server="alpha",
            name="inspect",
            full_name="alpha.inspect",
            description="Inspect file",
            input_schema={
                "type": "object",
                "properties": {"file_path": {"type": "string"}},
                "required": ["file_path"],
            },
            read_only_hint=True,
            meta=ToolMeta(
                phases=[AuditPhase.HYPOTHESIS, AuditPhase.VERIFY],
                capability=ToolCapability.STRUCTURE,
                stage=1,
            ),
        ),
    ]


async def test_planner_handles_meta_tools_user_instruction_and_retry_on_gt_3_steps(
    tmp_path: Path,
) -> None:
    too_many_steps = {
        "text": "Trying 4 steps",
        "tool_calls": [
            {"id": f"c{i}", "name": "alpha.inspect", "arguments": {"file_path": f"src/F{i}.sol"}}
            for i in range(4)
        ],
        "usage": {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150, "cost_usd": 0.01},
    }
    valid_reply = {
        "text": "Proposing hypothesis and inspecting Vault.sol",
        "tool_calls": [
            {
                "id": "c_hyp",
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
                "id": "c_step",
                "name": "alpha.inspect",
                "arguments": {"file_path": "src/Vault.sol"},
            },
            {
                "id": "c_phase",
                "name": "request_phase_transition",
                "arguments": {"target_phase": "VERIFY", "rationale": "Ready to verify"},
            },
        ],
        "usage": {"input_tokens": 120, "output_tokens": 80, "total_tokens": 200, "cost_usd": 0.02},
    }

    reasoning = _ScriptedReasoning([too_many_steps, valid_reply])
    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        catalog = _FakeCatalog(_specs())
        ctx_mgr = ContextManager(catalog, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, catalog, max_plan_retries=2)
        assert isinstance(planner, IPlanning)

        out = await planner.create_plan(
            PlanningRequest(
                audit_id="AUD-1",
                phase=AuditPhase.HYPOTHESIS,
                objective="Find bugs",
                user_instruction="Focus on withdraw()",
            )
        )

        assert len(reasoning.calls) == 2
        assert "Focus on withdraw()" in reasoning.calls[0]["messages"][0]["content"]
        assert "at most 3 tool steps" in reasoning.calls[1]["messages"][-1]["content"]

        assert out.plan.status == PlanStatus.READY
        assert len(out.plan.steps) == 1
        assert out.plan.steps[0].tool_name == "alpha.inspect"
        assert len(out.hypothesis_proposals) == 1
        assert out.hypothesis_proposals[0].vulnerability_type == VulnerabilityType.REENTRANCY
        assert out.transition_hint is True
        assert planner.last_usage["total_tokens"] == 350


async def test_planner_rejects_finding_updates_and_handles_context_overflow(
    tmp_path: Path,
) -> None:
    bad_reply = {
        "text": "Trying to confirm",
        "finding_updates": [{"status": "CONFIRMED"}],
        "tool_calls": [],
    }
    overflow_err = LlmClientError("maximum context length", status_code=400, context_overflow=True)
    ok_after_trim = {
        "text": "Recovered after history trim",
        "tool_calls": [
            {"id": "c1", "name": "alpha.inspect", "arguments": {"file_path": "src/Vault.sol"}}
        ],
    }

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        catalog = _FakeCatalog(_specs())
        ctx_mgr = ContextManager(catalog, store, proj.project_id)

        # Case 1: exhausted retries -> PlanStatus.INVALID
        p_invalid = Planner(
            _ScriptedReasoning([bad_reply, bad_reply]), ctx_mgr, catalog, max_plan_retries=1
        )
        out_inv = await p_invalid.create_plan(
            PlanningRequest(audit_id="AUD-1", phase=AuditPhase.VERIFY, objective="Verify")
        )
        assert out_inv.plan.status == PlanStatus.INVALID
        assert out_inv.plan.steps == []

        # Case 2: context overflow triggers single retry without history
        p_overflow = Planner(_ScriptedReasoning([overflow_err, ok_after_trim]), ctx_mgr, catalog)
        out_ok = await p_overflow.create_plan(
            PlanningRequest(audit_id="AUD-1", phase=AuditPhase.VERIFY, objective="Verify")
        )
        assert out_ok.plan.status == PlanStatus.READY
        assert len(out_ok.plan.steps) == 1


async def test_planner_retries_empty_tool_calls_with_required_tool_choice(
    tmp_path: Path,
) -> None:
    class _ToolChoiceReasoning(_ScriptedReasoning):
        def __init__(self, responses: list[dict[str, Any]]) -> None:
            super().__init__(responses)
            self.tool_choices: list[str | None] = []

        def set_next_tool_choice(self, tool_choice: str | None) -> None:
            self.tool_choices.append(tool_choice)

    reasoning = _ToolChoiceReasoning(
        [
            {"text": "Scoping looks complete.", "tool_calls": []},
            {
                "text": "Advancing phase",
                "tool_calls": [
                    {
                        "id": "c_tr",
                        "name": "request_phase_transition",
                        "arguments": {"target_phase": "RECON", "rationale": "Scoping done"},
                    }
                ],
            },
        ]
    )

    with ProjectStore(tmp_path / "store.sqlite") as store:
        proj = store.get_or_create_project(tmp_path)
        catalog = _FakeCatalog(_specs())
        ctx_mgr = ContextManager(catalog, store, proj.project_id)
        planner = Planner(reasoning, ctx_mgr, catalog, max_plan_retries=2)

        out = await planner.create_plan(
            PlanningRequest(audit_id="AUD-1", phase=AuditPhase.SCOPING, objective="Scope")
        )
        assert out.plan.status == PlanStatus.READY
        assert out.transition_hint is True
        # Planner enforces tool_choice="required" from attempt 0 (preventing text-only retries)
        assert reasoning.tool_choices == ["required", "required"]
        assert len(reasoning.calls) == 2
        retry_msg = reasoning.calls[1]["messages"][-1]["content"]
        assert "request_phase_transition" in retry_msg
        assert "Empty tool_calls" in retry_msg
