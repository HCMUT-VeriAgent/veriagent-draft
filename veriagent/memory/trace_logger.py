"""Structured JSONL observability logger for LLM and MCP calls (ADR D13).

Writes chronological events to `workspaces/<audit_id>/trace.jsonl` as the primary
audit-trail (NFR2) and cost/latency data source for `veriagent/eval/` (ADR D8).
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


def hash_prompt(prompt_text: str) -> str:
    return hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()


class LlmTraceEvent(BaseModel):
    event_type: Literal["llm_call"] = "llm_call"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    audit_id: str
    phase: str | None = None
    step_id: str | None = None
    model: str
    temperature: float = 0.0
    prompt_hash: str
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    latency_ms: int = Field(default=0, ge=0)
    status: str = "ok"
    error: str | None = None


class McpTraceEvent(BaseModel):
    event_type: Literal["mcp_call"] = "mcp_call"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    audit_id: str
    phase: str | None = None
    step_id: str | None = None
    server: str
    tool: str
    full_tool_name: str
    tool_version: str = "unknown"
    args_hash: str
    workspace_epoch: int = Field(default=0, ge=0)
    hypothesis_id: str | None = None
    status: str
    duration_ms: int = Field(default=0, ge=0)
    resource_uri: str | None = None
    sha256: str | None = None
    cached: bool = False
    error_code: str | None = None


class TraceSummary(BaseModel):
    total_events: int = 0
    llm_calls: int = 0
    mcp_calls: int = 0
    cached_mcp_calls: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    total_llm_latency_ms: int = 0
    total_mcp_duration_ms: int = 0


class TraceLogger:
    """Thread-safe append-only JSONL logger for `workspaces/<audit_id>/trace.jsonl`."""

    def __init__(self, trace_path: Path | str) -> None:
        self._trace_path = Path(trace_path).resolve()
        self._trace_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    @property
    def trace_path(self) -> Path:
        return self._trace_path

    def _append(self, model: BaseModel) -> None:
        line = model.model_dump_json() + "\n"
        with self._lock, self._trace_path.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()

    def log_llm_call(
        self,
        *,
        audit_id: str,
        model: str,
        prompt_hash: str,
        temperature: float = 0.0,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        latency_ms: int = 0,
        phase: str | None = None,
        step_id: str | None = None,
        status: str = "ok",
        error: str | None = None,
    ) -> LlmTraceEvent:
        event = LlmTraceEvent(
            audit_id=audit_id,
            phase=phase,
            step_id=step_id,
            model=model,
            temperature=temperature,
            prompt_hash=prompt_hash,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            status=status,
            error=error,
        )
        self._append(event)
        return event

    def log_mcp_call(
        self,
        *,
        audit_id: str,
        server: str,
        tool: str,
        args_hash: str,
        status: str,
        duration_ms: int = 0,
        tool_version: str = "unknown",
        workspace_epoch: int = 0,
        hypothesis_id: str | None = None,
        resource_uri: str | None = None,
        sha256: str | None = None,
        cached: bool = False,
        error_code: str | None = None,
        phase: str | None = None,
        step_id: str | None = None,
    ) -> McpTraceEvent:
        event = McpTraceEvent(
            audit_id=audit_id,
            phase=phase,
            step_id=step_id,
            server=server,
            tool=tool,
            full_tool_name=f"{server}.{tool}",
            tool_version=tool_version,
            args_hash=args_hash,
            workspace_epoch=workspace_epoch,
            hypothesis_id=hypothesis_id,
            status=status,
            duration_ms=duration_ms,
            resource_uri=resource_uri,
            sha256=sha256,
            cached=cached,
            error_code=error_code,
        )
        self._append(event)
        return event

    def read_events(self) -> list[dict[str, Any]]:
        if not self._trace_path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self._trace_path.open("r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if line:
                    events.append(json.loads(line))
        return events

    def summarize(self) -> TraceSummary:
        events = self.read_events()
        summary = TraceSummary(total_events=len(events))
        for ev in events:
            etype = ev.get("event_type")
            if etype == "llm_call":
                summary.llm_calls += 1
                summary.total_input_tokens += int(ev.get("input_tokens", 0))
                summary.total_output_tokens += int(ev.get("output_tokens", 0))
                summary.total_cost_usd += float(ev.get("cost_usd", 0.0))
                summary.total_llm_latency_ms += int(ev.get("latency_ms", 0))
            elif etype == "mcp_call":
                summary.mcp_calls += 1
                if ev.get("cached"):
                    summary.cached_mcp_calls += 1
                summary.total_mcp_duration_ms += int(ev.get("duration_ms", 0))
        summary.total_tokens = summary.total_input_tokens + summary.total_output_tokens
        summary.total_cost_usd = round(summary.total_cost_usd, 8)
        return summary
