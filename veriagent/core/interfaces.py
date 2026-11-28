"""Acyclic Protocol contracts between VeriAgent modules (ADR D10)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from veriagent.schemas import (
    ApprovalDecision,
    AuditContext,
    AuditPhase,
    AuditSessionOutput,
    AuditTaskRequest,
    ContextRequest,
    ContextUpdateRequest,
    ContextUpdateResult,
    CoverageReport,
    ExecutionRequest,
    ExecutionResult,
    PlannerOutput,
    PlanningRequest,
    PlanStep,
    ToolSpec,
)

T = TypeVar("T")


@runtime_checkable
class IAuditControl(Protocol):
    async def start_audit(self, request: AuditTaskRequest) -> AuditSessionOutput: ...


@runtime_checkable
class IApprovalPolicy(Protocol):
    """Injected into AgentLoop for AutonomousPolicy or ReplApprovalPolicy (ADR D10, D12)."""

    async def approve(self, step: PlanStep, tool_spec: ToolSpec) -> ApprovalDecision: ...


@runtime_checkable
class IToolCatalog(Protocol):
    """Dynamic tool metadata catalog sourced from MCP `tools/list` (ADR D2, D10)."""

    async def list_tools(self, phase: AuditPhase | None = None) -> list[ToolSpec]: ...

    async def get_tool(self, full_name: str) -> ToolSpec | None: ...


@runtime_checkable
class IMcpHub(IToolCatalog, Protocol):
    """Sole MCP stdio client hub managing server lifecycles and tool invocation (ADR D1)."""

    async def initialize_server(self, server_name: str) -> str: ...

    async def call_tool(
        self,
        full_name: str,
        arguments: dict[str, Any],
        *,
        hypothesis_id: str | None = None,
        workspace_epoch: int = 0,
        timeout_override_s: float | None = None,
    ) -> ExecutionResult: ...

    async def read_resource(self, server_name: str, uri: str) -> str: ...

    async def close_all(self) -> None: ...


@runtime_checkable
class IPlanning(Protocol):
    async def create_plan(self, request: PlanningRequest) -> PlannerOutput: ...


@runtime_checkable
class IActionExecution(Protocol):
    async def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


@runtime_checkable
class ICoverageGate(Protocol):
    async def check(self, hypothesis_id: str) -> CoverageReport: ...


@runtime_checkable
class IContextAccess(Protocol):
    async def get_context(self, request: ContextRequest) -> AuditContext: ...

    async def update_context(self, request: ContextUpdateRequest) -> ContextUpdateResult: ...


@runtime_checkable
class IMemoryAccess(Protocol):
    def fetch_session_data(self, audit_id: str, filters: dict[str, Any]) -> dict[str, Any]: ...

    def save_step_update(self, audit_id: str, record: dict[str, Any]) -> bool: ...

    def persist_session(self, audit_id: str) -> Path: ...


@runtime_checkable
class IReasoning(Protocol):
    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]: ...


@runtime_checkable
class IAuditReport(Protocol):
    def generate_report(
        self,
        session_output: AuditSessionOutput,
        formats: list[str],
    ) -> dict[str, Path]: ...
