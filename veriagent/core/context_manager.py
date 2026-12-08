"""Context Manager & 6-layer prompt assembler (L0-L5) with token budgeting (ADR D5, D6, D7).

Assembles:
- L0-L3: static cached prompt layers from `veriagent/prompts/`.
- L4: dynamic native tool schemas sourced from `IToolCatalog.list_tools(phase)` + 2 core meta-tools.
- L5: phase-aware, budget-bounded `AuditContext` including cross-session prior findings.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from veriagent.core.interfaces import IToolCatalog
from veriagent.memory.project_store import ProjectStore
from veriagent.schemas import (
    AuditContext,
    AuditPhase,
    ContextRequest,
    ContextUpdateRequest,
    ContextUpdateResult,
    ContractContext,
    ContractSummary,
    HypothesisStatus,
    ToolCapability,
    ToolSpec,
)

DEFAULT_CONTEXT_TOKEN_BUDGET = 36_000
MIN_RECOMMENDED_TOKEN_BUDGET = 30_000
MAX_RECOMMENDED_TOKEN_BUDGET = 40_000

_STATIC_LAYER_FILES: tuple[tuple[str, str], ...] = (
    ("L0", "l0_role_rules.md"),
    ("L1", "l1_methodology.md"),
    ("L2", "l2_checklists.md"),
    ("L3", "l3_evidence_triage.md"),
)

# ONLY two internal core meta-tools are permitted outside MCP (ADR D5)
CORE_META_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "propose_hypotheses",
        "description": (
            "Propose new vulnerability hypotheses grounded in observed context; "
            "the system assigns hypothesis_id values."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "hypotheses": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "vulnerability_type": {"type": "string"},
                            "target_location": {
                                "type": "object",
                                "properties": {
                                    "file": {"type": "string"},
                                    "contract": {"type": "string"},
                                    "function": {"type": "string"},
                                    "line_start": {"type": "integer"},
                                    "line_end": {"type": "integer"},
                                },
                                "required": ["file"],
                            },
                            "trigger_condition": {"type": "string"},
                            "rationale": {"type": "string"},
                        },
                        "required": [
                            "vulnerability_type",
                            "target_location",
                            "trigger_condition",
                        ],
                    },
                }
            },
            "required": ["hypotheses"],
        },
        "meta": {"internal": True},
    },
    {
        "name": "request_phase_transition",
        "description": (
            "Signal readiness to transition to the next audit phase; "
            "code phase gates make the final decision."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_phase": {
                    "type": "string",
                    "enum": [p.value for p in AuditPhase],
                },
                "rationale": {"type": "string"},
            },
            "required": ["target_phase", "rationale"],
        },
        "meta": {"internal": True},
    },
)


def estimate_tokens(text: str) -> int:
    """Deterministic ~4 chars/token estimator for budget enforcement."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _normalize_target_token(raw: str) -> str:
    return raw.replace("\\", "/").strip().lstrip("./").lower()


def _location_matches_targets(
    file_path: str,
    contract: str | None,
    function: str | None,
    hypothesis_id: str,
    focus_targets: list[str],
) -> bool:
    norm_file = _normalize_target_token(file_path)
    file_base = norm_file.rsplit("/", 1)[-1]
    file_stem = file_base[:-4] if file_base.endswith(".sol") else file_base
    norm_contract = (contract or "").strip().lower()
    norm_fn = (function or "").strip().lower()

    for raw in focus_targets:
        if hypothesis_id == raw:
            return True
        tok = _normalize_target_token(raw)
        if not tok:
            continue
        tok_base = tok.rsplit("/", 1)[-1]
        tok_stem = tok_base[:-4] if tok_base.endswith(".sol") else tok_base
        if (
            norm_file == tok
            or norm_file.endswith(f"/{tok}")
            or file_base == tok_base
            or (norm_contract and norm_contract in {tok, tok_stem})
            or (norm_fn and norm_fn == tok)
            or file_stem == tok_stem
        ):
            return True
    return False


_ESSENTIAL_OUTPUT_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "file",
        "relative_path",
        "contract",
        "findings",
        "total_finding_count",
        "in_scope_finding_count",
        "detectors",
        "matched_count",
        "edges",
        "call_edges",
        "compiled",
        "passed",
        "exploit_reproduced",
        "is_defensive_test",
        "poc_lint_passed",
        "violations",
        "lint_violations",
        "failure_summary",
        "summary",
        "exit_code",
        "match_path",
        "match_test",
        "poc_path",
        "resource_uri",
        "sha256",
        "error_code",
        "reverted_at_guard",
        "guard_proved",
        "violated",
        "counterexample",
    }
)


def _compact_output_data(
    data: dict[str, Any],
    *,
    max_str_chars: int = 800,
    max_list_items: int = 20,
) -> dict[str, Any]:
    """Keep only essential summary/evidence fields and truncate verbose payloads."""
    compacted: dict[str, Any] = {}
    for key in sorted(data.keys()):
        if key not in _ESSENTIAL_OUTPUT_KEYS:
            continue
        val = data[key]
        if isinstance(val, str) and len(val) > max_str_chars:
            compacted[key] = val[:max_str_chars] + "... [truncated]"
        elif isinstance(val, list) and len(val) > max_list_items:
            compacted[key] = [*val[:max_list_items], f"... (+{len(val) - max_list_items} more)"]
        else:
            compacted[key] = val
    return compacted


def _truncate_oversized_entry(
    entry: dict[str, Any],
    *,
    max_str_chars: int = 6000,
) -> dict[str, Any]:
    """Bound oversized raw string fields in a history entry without dropping core fields."""
    cloned = dict(entry)
    out_data = cloned.get("output_data")
    if not isinstance(out_data, dict):
        return cloned
    trimmed: dict[str, Any] = {}
    for key, val in out_data.items():
        if isinstance(val, str) and len(val) > max_str_chars:
            trimmed[key] = val[:max_str_chars] + "... [truncated]"
        else:
            trimmed[key] = val
    cloned["output_data"] = trimmed
    return cloned


def normalize_tool_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Normalize MCP JSON Schema into a portable provider-compatible function schema."""
    normalized = copy.deepcopy(schema) if schema else {}
    normalized.pop("$schema", None)
    if "$defs" in normalized:
        serialized = str(normalized.get("properties", {}))
        if "$defs" not in serialized and "#/$defs" not in serialized:
            normalized.pop("$defs", None)
    normalized.setdefault("type", "object")
    normalized.setdefault("properties", {})
    return normalized


class AssembledPrompt(BaseModel):
    static_system_prompt: str
    tools: list[dict[str, Any]] = Field(default_factory=list)
    dynamic_context_message: str
    estimated_context_tokens: int = Field(default=0, ge=0)
    estimated_total_tokens: int = Field(default=0, ge=0)


class ContextManager:
    """Phase-aware context builder, prompt assembler (L0-L5), and token budget manager."""

    def __init__(
        self,
        catalog: IToolCatalog,
        store: ProjectStore,
        project_id: str,
        *,
        prompts_dir: Path | None = None,
        max_context_tokens: int = DEFAULT_CONTEXT_TOKEN_BUDGET,
        contract_context: ContractContext | None = None,
    ) -> None:
        if max_context_tokens < 256:
            raise ValueError("max_context_tokens must be >= 256")
        self._catalog = catalog
        self._store = store
        self._project_id = project_id
        self._prompts_dir = (
            prompts_dir
            if prompts_dir is not None
            else Path(__file__).resolve().parents[1] / "prompts"
        )
        self._max_context_tokens = max_context_tokens
        self._contract_context = contract_context
        self._history: dict[str, list[dict[str, Any]]] = {}

    def set_contract_context(self, contract_context: ContractContext) -> None:
        self._contract_context = contract_context

    def _ingest_output_into_contract_context(self, data: dict[str, Any]) -> None:
        """Populate ContractContext incrementally from generic MCP output shapes (ADR D5, D7)."""
        if not data:
            return
        has_structural_keys = any(
            k in data for k in ("pragmas", "ast", "edges", "call_edges", "project_root")
        )
        if self._contract_context is None:
            if not has_structural_keys:
                return
            self._contract_context = ContractContext(
                project_root=str(data.get("project_root") or "."),
            )

        ctx = self._contract_context
        if data.get("project_root") and ctx.project_root in {"", "."}:
            ctx.project_root = str(data["project_root"])

        pragmas = data.get("pragmas")
        if isinstance(pragmas, list) and pragmas:
            cleaned = [str(p).strip() for p in pragmas if str(p).strip()]
            if cleaned:
                ctx.solidity_version = ", ".join(cleaned[:4])

        # AST summary (`{"file": ..., "contracts": [...]}`)
        ast = data.get("ast")
        if isinstance(ast, dict) and isinstance(ast.get("contracts"), list):
            ast_file = str(ast.get("file") or "unknown")
            by_key = {(c.name, c.file): c for c in ctx.contracts}
            for item in ast["contracts"]:
                if not isinstance(item, dict) or not item.get("name"):
                    continue
                cname = str(item["name"])
                inherits = [str(x) for x in (item.get("inherits") or []) if x]
                fn_names: list[str] = []
                for fn in item.get("functions") or []:
                    if isinstance(fn, dict) and fn.get("name"):
                        fn_names.append(str(fn["name"]))
                        quals = str(fn.get("qualifiers", "")).lower()
                        if ("external" in quals or "public" in quals) and len(
                            ctx.entry_points
                        ) < 30:
                            ep = f"{cname}.{fn['name']}"
                            if ep not in ctx.entry_points:
                                ctx.entry_points.append(ep)
                key = (cname, ast_file)
                if key in by_key:
                    existing = by_key[key]
                    for parent in inherits:
                        if parent not in existing.inherits:
                            existing.inherits.append(parent)
                    for fn_name in fn_names:
                        if fn_name not in existing.functions:
                            existing.functions.append(fn_name)
                elif len(ctx.contracts) < 30:
                    summary = ContractSummary(
                        name=cname,
                        file=ast_file,
                        inherits=inherits[:10],
                        functions=fn_names[:25],
                    )
                    ctx.contracts.append(summary)
                    by_key[key] = summary

        # Inheritance edges (`[{"child": ..., "parent": ..., "file": ...}]`)
        edges = data.get("edges")
        if isinstance(edges, list):
            by_name = {c.name: c for c in ctx.contracts}
            for edge in edges[:50]:
                if not isinstance(edge, dict):
                    continue
                child = str(edge.get("child") or "")
                parent = str(edge.get("parent") or "")
                cfile = str(edge.get("file") or "unknown")
                if not child or not parent:
                    continue
                if child in by_name:
                    if parent not in by_name[child].inherits:
                        by_name[child].inherits.append(parent)
                elif len(ctx.contracts) < 30:
                    summary = ContractSummary(name=child, file=cfile, inherits=[parent])
                    ctx.contracts.append(summary)
                    by_name[child] = summary

        # Compact call graph edges (`[{"caller": ..., "callee": ...}]`)
        call_edges = data.get("call_edges")
        if isinstance(call_edges, list):
            existing_calls = {
                (str(c.get("caller", "")), str(c.get("callee", ""))) for c in ctx.external_calls
            }
            for ce in call_edges[:40]:
                if not isinstance(ce, dict):
                    continue
                caller = str(ce.get("caller") or "")
                callee = str(ce.get("callee") or "")
                if caller and callee and (caller, callee) not in existing_calls:
                    if len(ctx.external_calls) >= 40:
                        break
                    ctx.external_calls.append({"caller": caller, "callee": callee})
                    existing_calls.add((caller, callee))

        # Bounded source snippet caching (`file` + `content` from read_file)
        file_key = data.get("file") or data.get("relative_path")
        content_val = data.get("content")
        if (
            isinstance(file_key, str)
            and file_key.endswith(".sol")
            and isinstance(content_val, str)
            and content_val
            and len(ctx.code_snippets) < 4
        ):
            ctx.code_snippets[file_key] = content_val[:4000]

    def load_static_layers(self) -> dict[str, str]:
        layers: dict[str, str] = {}
        for key, filename in _STATIC_LAYER_FILES:
            path = self._prompts_dir / filename
            if not path.is_file():
                raise FileNotFoundError(f"Missing static prompt layer {key}: {path}")
            layers[key] = path.read_text(encoding="utf-8").strip()
        return layers

    async def build_native_tool_schemas(
        self,
        phase: AuditPhase,
        *,
        available_tools: list[ToolSpec] | None = None,
        allowed_meta_tools: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Generate Layer L4 tool schemas dynamically from MCP `tools/list` + meta-tools."""
        specs = (
            list(available_tools)
            if available_tools is not None
            else await self._catalog.list_tools(phase=phase)
        )
        if phase == AuditPhase.VERIFY:
            specs = [s for s in specs if s.meta.capability != ToolCapability.STATIC]

        schemas: list[dict[str, Any]] = []
        for spec in specs:
            schemas.append(
                {
                    "name": spec.full_name,
                    "description": spec.description,
                    "input_schema": normalize_tool_schema(spec.input_schema),
                    "annotations": {
                        "readOnlyHint": spec.read_only_hint,
                        "destructiveHint": spec.destructive_hint,
                    },
                    "meta": spec.meta.model_dump(mode="json"),
                }
            )
        for meta_tool in CORE_META_TOOLS:
            if allowed_meta_tools is not None and str(meta_tool["name"]) not in allowed_meta_tools:
                continue
            schemas.append(copy.deepcopy(meta_tool))
        return schemas

    async def get_context(self, request: ContextRequest) -> AuditContext:
        active_hyps = self._store.list_hypotheses(
            self._project_id,
            statuses={
                HypothesisStatus.OPEN,
                HypothesisStatus.IN_PROGRESS,
                HypothesisStatus.STALE,
            },
        )
        if request.focus_targets:
            focused = [
                h
                for h in active_hyps
                if _location_matches_targets(
                    h.target_location.file,
                    h.target_location.contract,
                    h.target_location.function,
                    h.hypothesis_id,
                    request.focus_targets,
                )
            ]
            if focused:
                active_hyps = focused

        prior_findings = self._store.get_prior_findings_summary(self._project_id)
        all_findings = self._store.list_findings(self._project_id)
        confirmed = [f for f in all_findings if f.status == HypothesisStatus.CONFIRMED]

        evidence_summary: list[dict[str, Any]] = []
        for hyp in active_hyps[: request.max_items]:
            for ev in self._store.list_evidence_for_hypothesis(hyp.hypothesis_id):
                evidence_summary.append(
                    {
                        "evidence_id": ev.evidence_id,
                        "hypothesis_id": hyp.hypothesis_id,
                        "type": ev.evidence_type.value,
                        "source_tool": ev.source_tool,
                        "file": ev.location.file,
                        "function": ev.location.function,
                    }
                )

        history: list[dict[str, Any]] = []
        if request.include_history:
            raw_hist = self._history.get(request.audit_id, [])
            windowed = raw_hist[-request.max_items :]
            keep_recent_from = max(0, len(windowed) - 5)
            for idx, entry in enumerate(windowed):
                is_recent = idx >= keep_recent_from
                out_data = entry.get("output_data")
                has_findings = isinstance(out_data, dict) and bool(
                    out_data.get("findings") or out_data.get("detectors")
                )
                if is_recent or has_findings:
                    bounded = _truncate_oversized_entry(entry)
                    if has_findings and isinstance(bounded.get("output_data"), dict):
                        out_copy = dict(bounded["output_data"])
                        raw_findings = out_copy.get("findings")
                        if isinstance(raw_findings, list) and len(raw_findings) > 20:
                            if request.focus_targets:
                                raw_findings = sorted(
                                    raw_findings,
                                    key=lambda item: (
                                        0
                                        if isinstance(item, dict)
                                        and _location_matches_targets(
                                            str((item.get("location") or {}).get("file", "")),
                                            (item.get("location") or {}).get("contract"),
                                            (item.get("location") or {}).get("function"),
                                            "",
                                            request.focus_targets,
                                        )
                                        else 1
                                    ),
                                )
                            out_copy["findings"] = raw_findings[:20]
                            out_copy["findings_truncated"] = True
                            bounded["output_data"] = out_copy
                    history.append(bounded)
                else:
                    history.append(
                        {
                            "step_id": entry.get("step_id"),
                            "tool_name": entry.get("tool_name"),
                            "status": entry.get("status"),
                            "summary": str(entry.get("summary", ""))[:160],
                        }
                    )

        ctx_copy = self._contract_context.model_copy(deep=True) if self._contract_context else None
        if (
            ctx_copy is not None
            and request.current_phase in {AuditPhase.SCOPING, AuditPhase.RECON}
            and len(ctx_copy.code_snippets) > 0
        ):
            # In SCOPING/RECON prioritize structural Repo Map over raw snippet bodies
            ctx_copy.code_snippets = {}

        audit_ctx = AuditContext(
            audit_id=request.audit_id,
            current_phase=request.current_phase,
            contract_context=ctx_copy,
            execution_history=history,
            active_hypotheses=active_hyps,
            evidence_summary=evidence_summary,
            prior_findings_summary=prior_findings,
            confirmed_findings=confirmed,
        )
        return self._fit_to_token_budget(audit_ctx)

    def compact_history_on_phase_transition(
        self,
        audit_id: str,
        *,
        previous_phase: AuditPhase,
        new_phase: AuditPhase,
    ) -> int:
        """Compact bulky tool outputs from prior phases while preserving findings/evidence."""
        if previous_phase == new_phase:
            return 0
        entries = self._history.get(audit_id)
        if not entries:
            return 0
        compacted_count = 0
        for entry in entries:
            out_data = entry.get("output_data")
            if not isinstance(out_data, dict) or not out_data:
                continue
            compact = _compact_output_data(out_data)
            if compact != out_data:
                entry["output_data"] = compact
                entry["summary"] = str(entry.get("summary", ""))[:200]
                compacted_count += 1
        return compacted_count

    def _fit_to_token_budget(self, audit_ctx: AuditContext) -> AuditContext:
        """Deterministically compress AuditContext to stay within max_context_tokens."""

        def _measure() -> int:
            return estimate_tokens(audit_ctx.model_dump_json())

        tokens = _measure()

        # 0. Compact bulky `output_data` in older history entries before dropping them
        if tokens > self._max_context_tokens:
            for entry in audit_ctx.execution_history[:-1]:
                if tokens <= self._max_context_tokens:
                    break
                out_data = entry.get("output_data")
                if isinstance(out_data, dict) and out_data:
                    entry["output_data"] = _compact_output_data(out_data, max_str_chars=400)
                    entry["summary"] = str(entry.get("summary", ""))[:160]
                    tokens = _measure()

        # 1. Drop oldest execution_history entries first (keep at least the newest entry)
        while tokens > self._max_context_tokens and len(audit_ctx.execution_history) > 1:
            audit_ctx.execution_history.pop(0)
            tokens = _measure()

        # 2. Drop code snippets from contract_context if still over budget
        if tokens > self._max_context_tokens and audit_ctx.contract_context is not None:
            snippets = audit_ctx.contract_context.code_snippets
            while tokens > self._max_context_tokens and snippets:
                first_key = next(iter(snippets))
                snippets.pop(first_key)
                tokens = _measure()
            while tokens > self._max_context_tokens and audit_ctx.contract_context.external_calls:
                audit_ctx.contract_context.external_calls.pop()
                tokens = _measure()

        # 3. Trim auxiliary summaries while preserving active_hypotheses
        while tokens > self._max_context_tokens and audit_ctx.evidence_summary:
            audit_ctx.evidence_summary.pop(0)
            tokens = _measure()

        while tokens > self._max_context_tokens and audit_ctx.prior_findings_summary:
            audit_ctx.prior_findings_summary.pop(0)
            tokens = _measure()

        while tokens > self._max_context_tokens and audit_ctx.confirmed_findings:
            audit_ctx.confirmed_findings.pop(0)
            tokens = _measure()

        while tokens > self._max_context_tokens and audit_ctx.execution_history:
            audit_ctx.execution_history.pop(0)
            tokens = _measure()

        audit_ctx.estimated_tokens = tokens
        return audit_ctx

    async def update_context(self, request: ContextUpdateRequest) -> ContextUpdateResult:
        for hyp in request.new_hypotheses:
            self._store.save_hypothesis(self._project_id, request.audit_id, hyp)

        res = request.execution_result
        hyp_ids = (
            [res.tool_run.hypothesis_id]
            if res.tool_run is not None and res.tool_run.hypothesis_id
            else []
        )
        for ev in res.evidence:
            self._store.save_evidence(
                self._project_id,
                request.audit_id,
                ev,
                hypothesis_ids=hyp_ids,
            )

        summary = res.tool_run.summary if res.tool_run is not None else ""
        if res.error is not None:
            summary = f"{res.error.error_code}: {res.error.message}"
        elif res.output is not None and not summary:
            summary = str(res.output.data)[:400]

        out_data = res.output.data if res.output else {}
        if res.status.value == "ok" and isinstance(out_data, dict):
            self._ingest_output_into_contract_context(out_data)

        self._history.setdefault(request.audit_id, []).append(
            {
                "step_id": request.step_id,
                "execution_id": res.execution_id,
                "tool_name": res.tool_name,
                "status": res.status.value,
                "summary": summary,
                "output_data": out_data,
            }
        )
        return ContextUpdateResult(
            audit_id=request.audit_id,
            updated_step_id=request.step_id,
            success=True,
        )

    async def build_prompt_layers(
        self,
        request: ContextRequest,
        *,
        execution_feedback: str | None = None,
        user_instruction: str | None = None,
        available_tools: list[ToolSpec] | None = None,
        allowed_meta_tools: set[str] | None = None,
    ) -> AssembledPrompt:
        layers = self.load_static_layers()
        static_system = "\n\n---\n\n".join(layers[k] for k in ("L0", "L1", "L2", "L3"))
        tools = await self.build_native_tool_schemas(
            request.current_phase,
            available_tools=available_tools,
            allowed_meta_tools=allowed_meta_tools,
        )

        # Reserve budget for feedback & user instruction when fitting Layer L5 AuditContext
        overhead_parts: list[str] = []
        if execution_feedback:
            overhead_parts.append(f"## Execution Feedback\n{execution_feedback}")
        if user_instruction:
            overhead_parts.append(f"## User Instruction\n{user_instruction}")
        overhead_text = "\n\n".join(overhead_parts)
        overhead_tokens = estimate_tokens(overhead_text)

        saved_budget = self._max_context_tokens
        if overhead_tokens > 0 and self._max_context_tokens > overhead_tokens + 256:
            self._max_context_tokens = self._max_context_tokens - overhead_tokens
        try:
            audit_ctx = await self.get_context(request)
        finally:
            self._max_context_tokens = saved_budget

        ctx_block = f"## Layer L5 — AuditContext\n{audit_ctx.model_dump_json()}"
        dynamic_message = f"{ctx_block}\n\n{overhead_text}" if overhead_text else ctx_block

        ctx_tokens = estimate_tokens(dynamic_message)
        total_tokens = estimate_tokens(static_system) + estimate_tokens(str(tools)) + ctx_tokens

        return AssembledPrompt(
            static_system_prompt=static_system,
            tools=tools,
            dynamic_context_message=dynamic_message,
            estimated_context_tokens=ctx_tokens,
            estimated_total_tokens=total_tokens,
        )
