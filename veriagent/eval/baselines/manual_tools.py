"""Non-agentic static/fuzz MCP baseline (`manual_tools`, zero hard-coded tools, ADR D2/D8)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from veriagent.core.interfaces import IMcpHub, IReasoning
from veriagent.eval.baselines.chat_only import BaselineRunResult
from veriagent.eval.datasets.loaders import normalize_category
from veriagent.eval.datasets.schemas import BenchmarkCase
from veriagent.eval.matcher import PredictedFinding
from veriagent.schemas import (
    AuditPhase,
    CodeLocation,
    ExecutionResult,
    ToolCapability,
    ToolSpec,
    VerificationLevel,
)

_TARGET_CAPABILITIES: frozenset[ToolCapability] = frozenset(
    {ToolCapability.STATIC, ToolCapability.FUZZ}
)


def _build_dynamic_args(spec: ToolSpec, target_path: str) -> dict[str, Any]:
    props = spec.input_schema.get("properties")
    if not isinstance(props, dict):
        return {}
    args: dict[str, Any] = {}
    for key in ("target_path", "target", "path", "project_root", "file_path", "contract_path"):
        if key in props:
            args[key] = target_path
            break
    return args


def _has_all_required_args(spec: ToolSpec, args: dict[str, Any]) -> bool:
    required = spec.input_schema.get("required")
    if not isinstance(required, list):
        return True
    return all(str(req) in args for req in required)


def _is_eligible_manual_tool(spec: ToolSpec) -> bool:
    if not spec.read_only_hint or spec.meta.capability not in _TARGET_CAPABILITIES:
        return False
    if spec.meta.capability == ToolCapability.STATIC:
        return AuditPhase.RECON in spec.meta.phases
    return True


def _extract_int_line_bounds(
    item: dict[str, Any],
    loc_obj: dict[str, Any] | None,
) -> tuple[int | None, int | None]:
    raw_lines = (loc_obj.get("lines") if loc_obj else None) or item.get("lines")
    if isinstance(raw_lines, list):
        int_lines = sorted(int(x) for x in raw_lines if isinstance(x, int) and x >= 1)
        if int_lines:
            return int_lines[0], int_lines[-1]

    raw_start = (
        (loc_obj.get("line_start") if loc_obj else None)
        or (loc_obj.get("line") if loc_obj else None)
        or item.get("line_start")
        or item.get("line")
    )
    raw_end = (loc_obj.get("line_end") if loc_obj else None) or item.get("line_end") or raw_start
    start_val = int(raw_start) if isinstance(raw_start, int) and raw_start >= 1 else None
    end_val = int(raw_end) if isinstance(raw_end, int) and raw_end >= 1 else start_val
    if start_val is not None and end_val is not None and end_val < start_val:
        end_val = start_val
    return start_val, end_val


def _extract_predictions_from_result(
    result: ExecutionResult,
    *,
    case: BenchmarkCase,
    run_index: int,
    counter_start: int,
) -> list[PredictedFinding]:
    predictions: list[PredictedFinding] = []
    default_file = Path(case.target_path).name
    idx = counter_start

    for ev in result.evidence:
        idx += 1
        raw_cat = str(
            ev.content.get("vulnerability_type")
            or ev.content.get("category")
            or ev.content.get("detector")
            or ev.content.get("check")
            or "logic_error"
        )
        predictions.append(
            PredictedFinding(
                prediction_id=f"{case.case_id}_manual_{run_index}_{idx}",
                vulnerability_type=normalize_category(raw_cat),
                location=ev.location,
                verification_level=VerificationLevel.L1,
                status=None,
                title=str(
                    ev.content.get("title")
                    or ev.content.get("detector")
                    or ev.content.get("check")
                    or raw_cat
                ),
            )
        )

    if result.output is not None and isinstance(result.output.data, dict):
        raw_items = (
            result.output.data.get("findings")
            or result.output.data.get("alerts")
            or result.output.data.get("detectors")
            or result.output.data.get("issues")
            or []
        )
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                idx += 1
                raw_cat = str(
                    item.get("vulnerability_type")
                    or item.get("category")
                    or item.get("detector")
                    or item.get("template_id")
                    or item.get("check")
                    or item.get("type")
                    or item.get("title")
                    or "logic_error"
                )
                loc_raw = item.get("location")
                loc_obj = loc_raw if isinstance(loc_raw, dict) else None
                file_val = str(
                    (loc_obj.get("file") if loc_obj else None)
                    or item.get("file")
                    or item.get("filename")
                    or default_file
                )
                contract_val = (loc_obj.get("contract") if loc_obj else None) or item.get(
                    "contract"
                )
                function_val = (loc_obj.get("function") if loc_obj else None) or item.get(
                    "function"
                )
                line_start, line_end = _extract_int_line_bounds(item, loc_obj)
                loc = CodeLocation(
                    file=file_val,
                    contract=str(contract_val) if contract_val else None,
                    function=str(function_val) if function_val else None,
                    line_start=line_start,
                    line_end=line_end,
                )
                predictions.append(
                    PredictedFinding(
                        prediction_id=f"{case.case_id}_manual_{run_index}_{idx}",
                        vulnerability_type=normalize_category(raw_cat),
                        location=loc,
                        verification_level=VerificationLevel.L1,
                        status=None,
                        title=str(
                            item.get("title")
                            or item.get("detector")
                            or item.get("check")
                            or raw_cat
                        ),
                    )
                )

    return predictions


def _dedupe_predictions(items: list[PredictedFinding]) -> list[PredictedFinding]:
    seen: set[tuple[str, str, str | None, int | None]] = set()
    unique: list[PredictedFinding] = []
    for item in items:
        key = (
            item.vulnerability_type.value,
            item.location.file,
            item.location.function,
            item.location.line_start,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


class ManualToolsBaseline:
    """Discovers and runs read-only `STATIC`/`FUZZ` MCP tools via `IMcpHub.list_tools()`."""

    name = "manual_tools"

    def __init__(
        self,
        hub: IMcpHub,
        reasoning: IReasoning | None = None,
    ) -> None:
        self._hub = hub
        self._reasoning = reasoning

    async def run_case(
        self,
        case: BenchmarkCase,
        *,
        run_index: int = 0,
    ) -> BaselineRunResult:
        started = time.perf_counter()
        all_specs = await self._hub.list_tools()
        selected_specs = sorted(
            (spec for spec in all_specs if _is_eligible_manual_tool(spec)),
            key=lambda spec: (spec.meta.stage, spec.full_name),
        )

        predictions: list[PredictedFinding] = []
        raw_summaries: list[dict[str, Any]] = []
        limitations: list[str] = []
        tool_calls = 0

        if not selected_specs:
            limitations.append("No read-only static/fuzz MCP tools advertised by IMcpHub")

        for spec in selected_specs:
            args = _build_dynamic_args(spec, case.target_path)
            if not _has_all_required_args(spec, args):
                limitations.append(f"Skipped {spec.full_name}: unsatisfied required parameters")
                continue
            result = await self._hub.call_tool(spec.full_name, args)
            tool_calls += 1
            extracted = _extract_predictions_from_result(
                result,
                case=case,
                run_index=run_index,
                counter_start=len(predictions),
            )
            predictions.extend(extracted)
            raw_summaries.append(
                {
                    "tool": spec.full_name,
                    "status": result.status.value,
                    "extracted_count": len(extracted),
                }
            )

        predictions = _dedupe_predictions(predictions)

        input_tokens = 0
        output_tokens = 0
        total_tokens = 0
        cost_usd = 0.0
        raw_text = json.dumps(raw_summaries)

        if self._reasoning is not None and predictions:
            summary_resp = await self._reasoning.generate_with_tools(
                system_prompt="Summarize static and fuzz tool findings concisely.",
                messages=[
                    {
                        "role": "user",
                        "content": json.dumps(
                            [p.model_dump(mode="json") for p in predictions], indent=2
                        ),
                    }
                ],
                tools=[],
            )
            usage = dict(summary_resp.get("usage") or {})
            input_tokens = int(usage.get("input_tokens") or 0)
            output_tokens = int(usage.get("output_tokens") or 0)
            total_tokens = int(usage.get("total_tokens") or (input_tokens + output_tokens))
            cost_usd = float(usage.get("cost_usd") or 0.0)
            if summary_resp.get("text"):
                raw_text = str(summary_resp["text"])

        duration_ms = max(int((time.perf_counter() - started) * 1000), 0)
        return BaselineRunResult(
            baseline_name=self.name,
            case_id=case.case_id,
            run_index=run_index,
            predictions=predictions,
            total_tokens=total_tokens,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            duration_ms=duration_ms,
            tool_calls=tool_calls,
            raw_text=raw_text,
            limitations=limitations,
        )
