"""Approval policies injected into AgentLoop & ModeController (ADR D10, D12)."""

from __future__ import annotations

from collections.abc import Callable

from veriagent.schemas import ApprovalDecision, ApprovalStatus, PlanStep, ToolSpec


class AutonomousPolicy:
    """Approves all phase-validated tool executions inside isolated sandbox workspaces."""

    async def approve(self, step: PlanStep, tool_spec: ToolSpec) -> ApprovalDecision:
        return ApprovalDecision(status=ApprovalStatus.APPROVED)


class ReplApprovalPolicy:
    """Auto-approves read-only tools; prompts auditor for side-effect steps."""

    def __init__(
        self,
        prompt_fn: Callable[[PlanStep, ToolSpec], str] | None = None,
    ) -> None:
        self._prompt_fn = prompt_fn

    async def approve(self, step: PlanStep, tool_spec: ToolSpec) -> ApprovalDecision:
        if tool_spec.read_only_hint:
            return ApprovalDecision(status=ApprovalStatus.APPROVED)

        if self._prompt_fn is not None:
            answer = self._prompt_fn(step, tool_spec).strip()
        else:
            answer = input(
                f"[REPL Gate] Execute side-effect tool '{tool_spec.full_name}' "
                f"({step.description})? [y/N]: "
            ).strip()

        lower = answer.lower()
        if lower in {"y", "yes"}:
            return ApprovalDecision(status=ApprovalStatus.APPROVED)

        reason = answer[2:].strip() if lower.startswith("n:") else answer
        if not reason or reason.lower() in {"n", "no"}:
            reason = "Auditor denied side-effect action"
        return ApprovalDecision(status=ApprovalStatus.DENIED, feedback=reason)
