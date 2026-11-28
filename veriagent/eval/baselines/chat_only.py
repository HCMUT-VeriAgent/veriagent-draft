"""Single-turn LLM-only audit baseline (`chat_only`, `tools=[]`, ADR D8)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from veriagent.core.interfaces import IReasoning
from veriagent.eval.datasets.loaders import normalize_category
from veriagent.eval.datasets.schemas import BenchmarkCase
from veriagent.eval.matcher import PredictedFinding
from veriagent.schemas import CodeLocation


class BaselineRunResult(BaseModel):
    """Normalized execution record returned by evaluation baselines."""

    baseline_name: str
    case_id: str
    run_index: int = Field(default=0, ge=0)
    predictions: list[PredictedFinding] = Field(default_factory=list)
    total_tokens: int = Field(default=0, ge=0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    duration_ms: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    raw_text: str = ""
    limitations: list[str] = Field(default_factory=list)


_CHAT_SYSTEM_PROMPT = (
    "You are a Solidity smart contract security auditor. "
    "Inspect the provided Solidity source code without executing external tools and output ONLY a "
    "JSON object with key 'findings' containing a list of vulnerabilities. "
    "Each item must include: title, vulnerability_type, file, contract, function, "
    "line_start, line_end."
)


def _collect_solidity_sources(target_path: Path, max_chars: int) -> tuple[str, list[str]]:
    if target_path.is_file():
        files = [target_path]
        root = target_path.parent
    elif target_path.is_dir():
        files = sorted(target_path.rglob("*.sol"))
        root = target_path
    else:
        return "", []

    chunks: list[str] = []
    rel_paths: list[str] = []
    used = 0
    for sol_file in files:
        try:
            rel = sol_file.relative_to(root).as_posix()
        except ValueError:
            rel = sol_file.name
        rel_paths.append(rel)
        text = sol_file.read_text(encoding="utf-8", errors="replace")
        header = f"// === FILE: {rel} ===\n"
        block = f"{header}{text}\n"
        if used + len(block) > max_chars:
            remaining = max(max_chars - used - len(header) - 20, 0)
            if remaining > 0:
                chunks.append(f"{header}{text[:remaining]}\n// ... [truncated]\n")
            break
        chunks.append(block)
        used += len(block)
    return "\n".join(chunks), rel_paths


def _parse_json_findings(raw_text: str) -> list[dict[str, Any]]:
    stripped = raw_text.strip()
    if not stripped:
        return []

    fence = re.search(r"```(?:json)?\s*(.*?)```", stripped, flags=re.DOTALL | re.IGNORECASE)
    candidate = fence.group(1).strip() if fence else stripped
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return []

    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    if isinstance(parsed, dict):
        items = parsed.get("findings") or parsed.get("vulnerabilities") or []
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    return []


class ChatOnlyBaseline:
    """Evaluates raw LLM reasoning (`IReasoning`) with `tools=[]` and no verification."""

    name = "chat_only"

    def __init__(self, reasoning: IReasoning, *, max_source_chars: int = 40_000) -> None:
        self._reasoning = reasoning
        self._max_source_chars = max_source_chars

    async def run_case(
        self,
        case: BenchmarkCase,
        *,
        run_index: int = 0,
    ) -> BaselineRunResult:
        started = time.perf_counter()
        target = Path(case.target_path)
        source_bundle, rel_files = _collect_solidity_sources(target, self._max_source_chars)
        default_file = rel_files[0] if rel_files else Path(case.target_path).name

        limitations: list[str] = []
        if not source_bundle:
            limitations.append(f"No Solidity files found under target: {case.target_path}")
            return BaselineRunResult(
                baseline_name=self.name,
                case_id=case.case_id,
                run_index=run_index,
                limitations=limitations,
            )

        user_prompt = (
            f"Audit target `{case.name}` (suite={case.suite.value}).\n"
            f"Files included: {', '.join(rel_files)}\n\n"
            f"{source_bundle}"
        )
        response = await self._reasoning.generate_with_tools(
            system_prompt=_CHAT_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
            tools=[],
        )
        duration_ms = max(int((time.perf_counter() - started) * 1000), 0)

        raw_text = str(response.get("text") or "")
        usage = dict(response.get("usage") or {})
        raw_items = _parse_json_findings(raw_text)
        if raw_text.strip() and not raw_items:
            limitations.append("LLM response could not be parsed as JSON findings")

        predictions: list[PredictedFinding] = []
        for idx, item in enumerate(raw_items, start=1):
            raw_cat = str(item.get("vulnerability_type") or item.get("category") or "logic_error")
            line_start = item.get("line_start")
            line_end = item.get("line_end")
            loc = CodeLocation(
                file=str(item.get("file") or default_file),
                contract=item.get("contract"),
                function=item.get("function"),
                line_start=int(line_start)
                if isinstance(line_start, int) and line_start >= 1
                else None,
                line_end=int(line_end) if isinstance(line_end, int) and line_end >= 1 else None,
            )
            predictions.append(
                PredictedFinding(
                    prediction_id=f"{case.case_id}_chat_{run_index}_{idx}",
                    vulnerability_type=normalize_category(raw_cat),
                    location=loc,
                    verification_level=None,
                    status=None,
                    title=str(item.get("title") or f"{raw_cat} finding"),
                )
            )

        input_tokens = int(usage.get("input_tokens") or 0)
        output_tokens = int(usage.get("output_tokens") or 0)
        total_tokens = int(usage.get("total_tokens") or (input_tokens + output_tokens))
        cost_usd = float(usage.get("cost_usd") or 0.0)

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
            tool_calls=0,
            raw_text=raw_text,
            limitations=limitations,
        )
