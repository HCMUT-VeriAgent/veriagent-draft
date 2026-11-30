"""Planner: turns AuditContext + IToolCatalog into validated AuditPlans (ADR D2, D4, D5).

Contains zero hard-coded tool or server names. All tool schemas come dynamically from
IToolCatalog, plus strictly the 2 internal meta-tools (`propose_hypotheses` and
`request_phase_transition`).
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from veriagent.core.context_manager import CORE_META_TOOLS, ContextManager
from veriagent.core.interfaces import IReasoning, IToolCatalog
from veriagent.llm.client import LlmClientError
from veriagent.schemas import (
    AuditPhase,
    AuditPlan,
    CodeLocation,
    ContextRequest,
    HypothesisProposal,
    PlannerOutput,
    PlanningRequest,
    PlanStatus,
    PlanStep,
    ToolCapability,
    ToolSpec,
    VulnerabilityType,
)

_META_TOOL_NAMES = frozenset(str(t["name"]) for t in CORE_META_TOOLS)
_FORBIDDEN_RESPONSE_KEYS = frozenset({"finding_updates"})


class Planner:
    """Translates PlanningRequest into validated PlannerOutput via IReasoning."""

    def __init__(
        self,
        reasoning: IReasoning,
        context_manager: ContextManager,
        catalog: IToolCatalog,
        *,
        max_plan_retries: int = 3,
    ) -> None:
        self._reasoning = reasoning
        self._context_manager = context_manager
        self._catalog = catalog
        self._max_plan_retries = max_plan_retries
        self._last_usage: dict[str, Any] = {
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "cost_usd": 0.0,
        }

    @property
    def last_usage(self) -> dict[str, Any]:
        return dict(self._last_usage)

    async def create_plan(self, request: PlanningRequest) -> PlannerOutput:
        self._last_usage = {
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "cost_usd": 0.0,
        }

        ctx_req = ContextRequest(
            audit_id=request.audit_id,
            current_phase=request.phase,
            focus_targets=list(request.scope),
            include_history=True,
        )
        raw_meta = request.context.get("allowed_meta_tools")
        allowed_meta_tools = (
            {str(name) for name in raw_meta} if isinstance(raw_meta, list) else None
        )
        explicit_tools = list(request.available_tools) if request.available_tools else None
        assembled = await self._context_manager.build_prompt_layers(
            ctx_req,
            execution_feedback=request.execution_feedback,
            user_instruction=request.user_instruction,
            available_tools=explicit_tools,
            allowed_meta_tools=allowed_meta_tools,
        )

        allowed_specs = (
            explicit_tools
            if explicit_tools is not None
            else await self._catalog.list_tools(phase=request.phase)
        )
        if request.phase == AuditPhase.VERIFY:
            allowed_specs = [s for s in allowed_specs if s.meta.capability != ToolCapability.STATIC]
        allowed_map: dict[str, ToolSpec] = {s.full_name: s for s in allowed_specs}

        set_ctx = getattr(self._reasoning, "set_trace_context", None)
        if callable(set_ctx):
            set_ctx(audit_id=request.audit_id, phase=request.phase.value, step_id=None)

        scope_directive = self._build_scope_directive(request.phase, request.scope)
        user_prompt = (
            f"Current Phase: {request.phase.value}\n"
            f"Objective: {request.objective}\n"
            f"{scope_directive}\n"
            f"{assembled.dynamic_context_message}\n\n"
            "Select the next tool call(s) or internal meta-tools (`propose_hypotheses`, "
            "`request_phase_transition`) appropriate for this phase."
        )
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]

        errors: list[str] = []
        overflow_retried = False

        for _attempt in range(self._max_plan_retries + 1):
            try:
                response = await self._reasoning.generate_with_tools(
                    assembled.static_system_prompt,
                    messages,
                    assembled.tools,
                )
            except LlmClientError as exc:
                if exc.context_overflow and not overflow_retried:
                    overflow_retried = True
                    trimmed_req = ContextRequest(
                        audit_id=request.audit_id,
                        current_phase=request.phase,
                        focus_targets=list(request.scope),
                        include_history=False,
                    )
                    assembled = await self._context_manager.build_prompt_layers(
                        trimmed_req,
                        execution_feedback=request.execution_feedback,
                        user_instruction=request.user_instruction,
                        available_tools=explicit_tools,
                        allowed_meta_tools=allowed_meta_tools,
                    )
                    messages = [
                        {
                            "role": "user",
                            "content": (
                                f"Current Phase: {request.phase.value}\n"
                                f"Objective: {request.objective}\n"
                                f"{scope_directive}\n"
                                f"{assembled.dynamic_context_message}"
                            ),
                        }
                    ]
                    continue
                errors = [str(exc)]
                break

            usage = response.get("usage")
            if isinstance(usage, dict):
                self._last_usage["input_tokens"] += int(usage.get("input_tokens", 0))
                self._last_usage["output_tokens"] += int(usage.get("output_tokens", 0))
                self._last_usage["total_tokens"] += int(usage.get("total_tokens", 0))
                self._last_usage["cost_usd"] = round(
                    self._last_usage["cost_usd"] + float(usage.get("cost_usd", 0.0)),
                    8,
                )

            parsed_or_errors = self._validate_response(response, request, allowed_map)
            if isinstance(parsed_or_errors, PlannerOutput):
                return parsed_or_errors

            errors = parsed_or_errors
            if any("Empty tool_calls" in err for err in errors):
                set_choice = getattr(self._reasoning, "set_next_tool_choice", None)
                if callable(set_choice):
                    set_choice("required")
                prior_text = str(response.get("text", "")).strip()
                if prior_text:
                    messages.append({"role": "assistant", "content": prior_text})

            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Plan validation failed with errors:\n- "
                        + "\n- ".join(errors)
                        + "\nDo not reply with plain text only; call an allowed MCP tool or "
                        "call `request_phase_transition` to continue."
                    ),
                }
            )

        return PlannerOutput(
            reasoning_thought=f"Invalid plan after retries: {'; '.join(errors)}",
            plan=AuditPlan(
                audit_id=request.audit_id,
                phase=request.phase,
                objective=request.objective,
                steps=[],
                status=PlanStatus.INVALID,
            ),
            hypothesis_proposals=[],
            transition_hint=False,
        )

    @staticmethod
    def _build_scope_directive(phase: AuditPhase, scope: list[str]) -> str:
        if not scope:
            return ""
        joined = ", ".join(scope)
        if phase in {AuditPhase.SCOPING, AuditPhase.RECON}:
            guidance = (
                "Read all in-scope files completely FIRST before inspecting other files. "
                "Keep reconnaissance strictly focused on these files and only read parent/base "
                "contracts minimally when required for inheritance or call tracing."
            )
        elif phase == AuditPhase.HYPOTHESIS:
            guidance = (
                "Prioritize proposing vulnerability hypotheses specifically for the in-scope "
                "files FIRST; only inspect inherited/related contracts minimally when needed."
            )
        else:
            guidance = (
                "Prioritize verifying and building PoCs for hypotheses targeting the in-scope "
                "files FIRST before out-of-scope targets."
            )
        return f"Target Scope (STRICT PRIORITY): {joined}\nScope Rule: {guidance}\n"

    def _validate_response(
        self,
        response: dict[str, Any],
        request: PlanningRequest,
        allowed_map: dict[str, ToolSpec],
    ) -> PlannerOutput | list[str]:
        errors: list[str] = []

        for forbidden in _FORBIDDEN_RESPONSE_KEYS:
            if forbidden in response:
                errors.append(
                    f"Forbidden field '{forbidden}' present; LLMs cannot write findings directly"
                )

        thought = str(response.get("text", "")).strip()
        tool_calls = response.get("tool_calls", [])
        if not isinstance(tool_calls, list):
            return ["`tool_calls` must be a list"]

        proposals: list[HypothesisProposal] = []
        transition_hint = False
        steps: list[PlanStep] = []
        default_hyp_id = request.context.get("active_hypothesis_id")

        for idx, tc in enumerate(tool_calls):
            if not isinstance(tc, dict):
                errors.append(f"tool_calls[{idx}] must be an object")
                continue

            name = str(tc.get("name", ""))
            args = tc.get("arguments", {})
            if not isinstance(args, dict):
                errors.append(f"Tool '{name}' arguments must be a JSON object")
                continue
            if "_raw_arguments" in args:
                errors.append(f"Tool '{name}' received malformed JSON arguments")
                continue

            for forbidden in _FORBIDDEN_RESPONSE_KEYS:
                if forbidden in args:
                    errors.append(f"Tool '{name}' cannot include forbidden field '{forbidden}'")

            if name == "propose_hypotheses":
                raw_hyps = args.get("hypotheses", [])
                if not isinstance(raw_hyps, list):
                    errors.append("propose_hypotheses.hypotheses must be a list")
                    continue
                for h_idx, item in enumerate(raw_hyps):
                    try:
                        proposals.append(self._parse_hypothesis_proposal(item))
                    except (ValidationError, ValueError) as exc:
                        errors.append(f"propose_hypotheses[{h_idx}] invalid: {exc}")

            elif name == "request_phase_transition":
                transition_hint = True

            elif name in _META_TOOL_NAMES:
                errors.append(f"Unhandled internal meta-tool '{name}'")

            else:
                spec = allowed_map.get(name)
                if spec is None:
                    errors.append(
                        f"Tool '{name}' is not allowed in phase {request.phase.value} "
                        f"(allowed: {sorted(allowed_map.keys())})"
                    )
                    continue

                required_keys = spec.input_schema.get("required", [])
                if isinstance(required_keys, list):
                    missing_keys = [k for k in required_keys if k not in args]
                    if missing_keys:
                        errors.append(
                            f"Tool '{name}' missing required parameter(s): {missing_keys}"
                        )
                        continue

                hyp_id = args.get("hypothesis_id") or (
                    str(default_hyp_id) if default_hyp_id else None
                )
                steps.append(
                    PlanStep(
                        description=f"Invoke {name}",
                        tool_name=name,
                        parameters=args,
                        hypothesis_id=hyp_id,
                    )
                )

        if request.phase in {AuditPhase.HYPOTHESIS, AuditPhase.VERIFY} and len(steps) > 3:
            errors.append(
                f"Phase {request.phase.value} allows at most 3 tool steps, got {len(steps)}"
            )

        if not errors and not steps and not proposals and not transition_hint:
            meta_names = ", ".join(sorted(_META_TOOL_NAMES))
            errors.append(
                "Empty tool_calls: do not reply with plain text only. "
                f"Call an allowed MCP tool for phase {request.phase.value} or call a "
                f"registered meta-tool ({meta_names}) to continue."
            )

        if errors:
            return errors

        try:
            plan = AuditPlan(
                audit_id=request.audit_id,
                phase=request.phase,
                objective=request.objective,
                steps=steps,
                status=PlanStatus.READY,
            )
        except ValidationError as exc:
            return [str(exc)]

        return PlannerOutput(
            reasoning_thought=thought or json.dumps([s.tool_name for s in steps]),
            plan=plan,
            hypothesis_proposals=proposals,
            transition_hint=transition_hint,
        )

    @staticmethod
    def _parse_hypothesis_proposal(raw: Any) -> HypothesisProposal:
        if not isinstance(raw, dict):
            raise ValueError("Hypothesis proposal must be an object")

        raw_type = str(raw.get("vulnerability_type", "")).strip().upper()
        try:
            vtype = VulnerabilityType(raw_type)
        except ValueError as exc:
            valid = ", ".join(v.value for v in VulnerabilityType)
            raise ValueError(
                f"Unknown vulnerability_type '{raw_type}'; expected one of [{valid}]"
            ) from exc

        loc_raw = raw.get("target_location")
        if not isinstance(loc_raw, dict):
            raise ValueError("target_location must be an object")
        location = CodeLocation.model_validate(loc_raw)

        return HypothesisProposal(
            vulnerability_type=vtype,
            target_location=location,
            trigger_condition=str(raw.get("trigger_condition", "")),
            rationale=str(raw.get("rationale", "")),
        )
