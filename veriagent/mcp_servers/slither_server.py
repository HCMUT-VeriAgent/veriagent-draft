"""Isolated stdio MCP server for Slither static analysis & structure graphs (ADR D1, D2, D9)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.mcpserver import Context, MCPServer

from veriagent.mcp_servers.common import (
    ArtifactStore,
    detect_binary_version,
    file_uri_to_path,
    get_env_workspace_roots,
    resolve_within_roots,
    run_subprocess_isolated,
    veriagent_meta,
)
from veriagent.schemas.ids import new_run_id

NOISY_DETECTORS = frozenset({"naming-convention", "solc-version", "pragma", "dead-code"})
NOISY_IMPACTS = frozenset({"Optimization"})
_IMPACT_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "informational": 3}
_CONFIDENCE_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_DOT_EDGE_RE = re.compile(r'"?([^"\n;]+?)"?\s*->\s*"?([^"\n;\[]+?)"?(?:\s*\[[^\]]*\])?\s*;?')


def _matches_scope_files(file_path: str, scope_files: list[str] | None) -> bool:
    if not scope_files or not file_path:
        return False
    norm_f = file_path.replace("\\", "/").strip().lstrip("./").lower()
    base_f = norm_f.rsplit("/", 1)[-1]
    stem_f = base_f[:-4] if base_f.endswith(".sol") else base_f
    for raw in scope_files:
        norm_s = raw.replace("\\", "/").strip().lstrip("./").lower()
        if not norm_s:
            continue
        base_s = norm_s.rsplit("/", 1)[-1]
        stem_s = base_s[:-4] if base_s.endswith(".sol") else base_s
        if (
            norm_f == norm_s
            or norm_f.endswith(f"/{norm_s}")
            or base_f == base_s
            or stem_f == stem_s
        ):
            return True
    return False


def _summarize_call_graph_printers(
    printers: list[dict[str, Any]],
    *,
    contract_filter: str | None = None,
    scope_files: list[str] | None = None,
    max_edges: int = 80,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Extract compact `{caller, callee}` edges from Slither call-graph printers without raw DOT."""
    scope_tokens: set[str] = set()
    if contract_filter:
        scope_tokens.add(contract_filter.strip().lower())
    for raw in scope_files or []:
        base = raw.replace("\\", "/").strip().rsplit("/", 1)[-1].lower()
        if base.endswith(".sol"):
            base = base[:-4]
        if base:
            scope_tokens.add(base)

    seen: set[tuple[str, str]] = set()
    prioritized: list[dict[str, str]] = []
    other: list[dict[str, str]] = []
    summaries: list[dict[str, Any]] = []

    for item in printers:
        if not isinstance(item, dict):
            continue
        desc = str(item.get("description", "")).strip()
        add_fields = item.get("additional_fields") or {}
        dot_blob = ""
        if isinstance(add_fields, dict):
            for val in add_fields.values():
                if isinstance(val, str) and "->" in val:
                    dot_blob += "\n" + val
        scan_text = f"{desc}\n{dot_blob}"

        for match in _DOT_EDGE_RE.finditer(scan_text):
            caller = match.group(1).strip().strip('"')
            callee = match.group(2).strip().strip('"')
            if not caller or not callee or len(caller) > 120 or len(callee) > 120:
                continue
            key = (caller, callee)
            if key in seen:
                continue
            seen.add(key)
            edge = {"caller": caller, "callee": callee}
            combined_low = f"{caller} {callee}".lower()
            if scope_tokens and any(tok in combined_low for tok in scope_tokens):
                prioritized.append(edge)
            else:
                other.append(edge)

        if len(summaries) < 5 and desc:
            summaries.append({"description": desc[:260]})

    edges = (prioritized + other)[:max_edges]
    return edges, summaries


artifact_store = ArtifactStore()
server = MCPServer(name="slither", version="0.1.0", log_level="WARNING")


async def _get_roots(ctx: Context[Any, Any] | None) -> list[Path]:
    if ctx is not None:
        try:
            res = await ctx.session.list_roots()
            if res.roots:
                return [file_uri_to_path(str(r.uri)) for r in res.roots]
        except Exception:
            pass
    return get_env_workspace_roots()


def _make_result(payload: dict[str, Any], *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))],
        structured_content=payload,
        is_error=is_error,
    )


def filter_slither_detectors(
    raw_json: dict[str, Any],
    *,
    include_informational: bool = False,
) -> list[dict[str, Any]]:
    """Noise-reduction pipeline normalizing raw Slither JSON into compact alerts."""
    detectors = raw_json.get("results", {}).get("detectors", [])
    seen: set[tuple[str, str, str, str]] = set()
    normalized: list[dict[str, Any]] = []

    for item in detectors:
        check = str(item.get("check", "unknown"))
        impact = str(item.get("impact", "Informational"))
        confidence = str(item.get("confidence", "Low"))

        if not include_informational and (impact in NOISY_IMPACTS or check in NOISY_DETECTORS):
            continue

        elements = item.get("elements", []) or []
        file_path = ""
        contract_name = ""
        function_name = ""
        lines: list[int] = []
        key_elements: list[str] = []

        for elem in elements:
            etype = elem.get("type", "")
            ename = elem.get("name", "")
            src = elem.get("source_mapping", {}) or {}
            rel_file = src.get("filename_relative") or src.get("filename_short") or ""
            elem_lines = src.get("lines") or []
            if rel_file and not file_path:
                file_path = str(rel_file)
            if elem_lines and not lines:
                lines = [int(min(elem_lines)), int(max(elem_lines))]
            if etype == "contract" and not contract_name:
                contract_name = str(ename)
            elif etype == "function" and not function_name:
                function_name = str(ename)
                parent = (elem.get("type_specific_fields") or {}).get("parent") or {}
                if not contract_name and parent.get("name"):
                    contract_name = str(parent["name"])
            if ename:
                line_hint = f" (line {elem_lines[0]})" if elem_lines else ""
                key_elements.append(f"{ename}{line_hint}")

        dedup_key = (check, file_path, contract_name, function_name)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        normalized.append(
            {
                "detector": check,
                "impact": impact,
                "confidence": confidence,
                "location": {
                    "file": file_path,
                    "contract": contract_name or None,
                    "function": function_name or None,
                    "lines": lines,
                },
                "description": str(item.get("description", "")).strip()[:280],
                "key_elements": key_elements[:5],
            }
        )

    return normalized


def filter_findings_by_location(
    findings: list[dict[str, Any]],
    *,
    file: str,
    contract: str | None = None,
    function: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
) -> list[dict[str, Any]]:
    """Filter normalized Slither findings overlapping a hypothesis target location."""
    norm_target = file.replace("\\", "/").lstrip("./")
    matched: list[dict[str, Any]] = []

    for finding in findings:
        loc = finding.get("location", {})
        f_file = str(loc.get("file", "")).replace("\\", "/").lstrip("./")
        if not f_file or not (
            f_file == norm_target
            or f_file.endswith(f"/{norm_target}")
            or norm_target.endswith(f"/{f_file}")
        ):
            continue
        if contract and loc.get("contract") and loc["contract"] != contract:
            continue
        if (
            function
            and loc.get("function")
            and str(loc["function"]).split("(")[0] != function.split("(")[0]
        ):
            continue
        f_lines = loc.get("lines") or []
        if line_start is not None and f_lines:
            f_start = int(min(f_lines))
            f_end = int(max(f_lines))
            t_end = line_end if line_end is not None else line_start
            if f_end < line_start or t_end < f_start:
                continue
        matched.append(finding)

    return matched


def parse_solidity_ast_summary(file_path: Path) -> dict[str, Any]:
    """Extract compact structural AST summary from a Solidity source file."""
    content = file_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    contracts: list[dict[str, Any]] = []
    contract_re = re.compile(
        r"^\s*(?:abstract\s+)?(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+is\s+([^{]+))?"
    )
    fn_re = re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)([^{;]*)")

    current_contract: dict[str, Any] | None = None
    for idx, line in enumerate(lines, start=1):
        cm = contract_re.match(line)
        if cm:
            inherits_raw = cm.group(3) or ""
            inherits = [x.strip() for x in inherits_raw.split(",") if x.strip()]
            current_contract = {
                "kind": cm.group(1),
                "name": cm.group(2),
                "line": idx,
                "inherits": inherits,
                "functions": [],
            }
            contracts.append(current_contract)
            continue

        fm = fn_re.match(line)
        if fm and current_contract is not None:
            qualifiers = fm.group(3).strip()
            current_contract["functions"].append(
                {
                    "name": fm.group(1),
                    "params": fm.group(2).strip(),
                    "qualifiers": qualifiers,
                    "line": idx,
                }
            )

    return {"file": file_path.name, "contracts": contracts}


async def _exec_slither_json(
    target_path: Path,
    *,
    extra_args: list[str] | None = None,
    timeout_s: float = 180.0,
) -> tuple[int, dict[str, Any] | None, str, bool]:
    slither_bin = shutil.which("slither")
    if not slither_bin:
        return (-1, None, "slither binary not found in PATH", False)

    cmd = [slither_bin, str(target_path), "--json", "-"]
    if extra_args:
        cmd.extend(extra_args)

    cwd = target_path if target_path.is_dir() else target_path.parent
    rc, stdout, stderr, timed_out = await run_subprocess_isolated(
        cmd,
        cwd=cwd,
        timeout_s=timeout_s,
    )
    if timed_out:
        return (rc, None, stderr, True)

    parsed: dict[str, Any] | None = None
    if stdout.strip():
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = None
    return (rc, parsed, stderr, False)


@server.resource("veriagent://runs/{run_id}/{artifact}")
def read_run_artifact(run_id: str, artifact: str) -> str:
    """Serve offloaded large Slither outputs via MCP resource URI."""
    return artifact_store.read_uri(f"veriagent://runs/{run_id}/{artifact}")


@server.tool(
    name="get_ast",
    description="Extract compact contract, inheritance, and function AST summary from a .sol file.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=60.0,
    ),
)
async def get_ast(file_path: str, ctx: Context[Any, Any]) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(file_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved.exists() or resolved.suffix != ".sol":
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"Target '{file_path}' is not an existing Solidity (.sol) file",
            }
        )

    summary = parse_solidity_ast_summary(resolved)
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("slither"),
            "ast": summary,
        }
    )


@server.tool(
    name="get_inheritance_graph",
    description=(
        "Extract contract inheritance edges (child -> parent) across target Solidity files."
    ),
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=60.0,
    ),
)
async def get_inheritance_graph(
    target_path: str = ".",
    scope_files: list[str] | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(target_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    excluded_dirs = {
        ".git",
        "node_modules",
        "lib",
        "out",
        "cache",
        "artifacts",
        ".veriagent",
    }
    if resolved.is_file() and resolved.suffix == ".sol":
        sol_files = [resolved]
    elif resolved.is_dir():
        sol_files = sorted(
            p
            for p in resolved.rglob("*.sol")
            if p.is_file() and not (excluded_dirs & set(p.relative_to(resolved).parts))
        )
    else:
        sol_files = []
    if not sol_files:
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"No Solidity (.sol) files found under '{target_path}'",
            }
        )

    in_scope_edges: list[dict[str, str]] = []
    other_edges: list[dict[str, str]] = []
    for sol in sol_files:
        ast = parse_solidity_ast_summary(sol)
        rel_name = sol.name
        is_scoped = _matches_scope_files(str(sol), scope_files)
        for contract in ast["contracts"]:
            for parent in contract["inherits"]:
                edge = {"child": contract["name"], "parent": parent, "file": rel_name}
                if is_scoped:
                    in_scope_edges.append(edge)
                else:
                    other_edges.append(edge)

    edges = (in_scope_edges + other_edges)[:100]
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("slither"),
            "edge_count": len(edges),
            "edges": edges,
        }
    )


@server.tool(
    name="get_call_graph",
    description="Extract internal and external call edges for Solidity contracts using Slither.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=90.0,
    ),
)
async def get_call_graph(
    target_path: str = ".",
    contract: str | None = None,
    scope_files: list[str] | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(target_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved.exists():
        return _make_result(
            {"status": "not_applicable", "reason": f"Target path '{target_path}' does not exist"}
        )

    rc, parsed, stderr, timed_out = await _exec_slither_json(
        resolved,
        extra_args=["--print", "call-graph"],
        timeout_s=80.0,
    )
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "SLITHER_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if parsed is None:
        return _make_result(
            {
                "status": "failed",
                "error_code": "SLITHER_EXECUTION_ERROR",
                "recoverable": True,
                "message": stderr or f"Slither exited with code {rc}",
            },
            is_error=True,
        )

    printers = parsed.get("results", {}).get("printers", []) or []
    call_edges, printer_summaries = _summarize_call_graph_printers(
        printers,
        contract_filter=contract,
        scope_files=scope_files,
        max_edges=80,
    )
    run_id = new_run_id()
    uri, digest = artifact_store.save_json("slither_call_graph.json", parsed, run_id=run_id)
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("slither"),
            "contract_filter": contract,
            "printer_count": len(printers),
            "edge_count": len(call_edges),
            "call_edges": call_edges,
            "printer_summaries": printer_summaries,
            "resource_uri": uri,
            "sha256": digest,
        }
    )


@server.tool(
    name="run_detectors",
    description="Run Slither static detectors over the project with noise-reduction pipeline.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON"],
        capability="static",
        stage=2,
        timeout_s=180.0,
    ),
)
async def run_detectors(
    target_path: str = ".",
    detectors: list[str] | None = None,
    include_informational: bool = False,
    scope_files: list[str] | None = None,
    max_findings: int = 25,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(target_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved.exists():
        return _make_result(
            {"status": "not_applicable", "reason": f"Target path '{target_path}' does not exist"}
        )

    extra_args = ["--detect", ",".join(detectors)] if detectors else None
    rc, parsed, stderr, timed_out = await _exec_slither_json(
        resolved,
        extra_args=extra_args,
        timeout_s=170.0,
    )
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "SLITHER_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if parsed is None:
        return _make_result(
            {
                "status": "failed",
                "error_code": "SLITHER_EXECUTION_ERROR",
                "recoverable": True,
                "message": stderr or f"Slither exited with code {rc}",
            },
            is_error=True,
        )

    all_findings = filter_slither_detectors(parsed, include_informational=include_informational)
    in_scope_count = sum(
        1
        for f in all_findings
        if _matches_scope_files(str(f.get("location", {}).get("file", "")), scope_files)
    )
    all_findings.sort(
        key=lambda f: (
            0
            if _matches_scope_files(str(f.get("location", {}).get("file", "")), scope_files)
            else 1,
            _IMPACT_RANK.get(str(f.get("impact", "")).lower(), 9),
            _CONFIDENCE_RANK.get(str(f.get("confidence", "")).lower(), 9),
            str(f.get("detector", "")),
        )
    )
    cap = max(1, min(int(max_findings), 100))
    selected = all_findings[:cap]

    run_id = new_run_id()
    uri, digest = artifact_store.save_json("slither_detectors.json", parsed, run_id=run_id)
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("slither"),
            "finding_count": len(selected),
            "total_finding_count": len(all_findings),
            "in_scope_finding_count": in_scope_count,
            "truncated": len(all_findings) > len(selected),
            "findings": selected,
            "resource_uri": uri,
            "sha256": digest,
        }
    )


@server.tool(
    name="query_findings",
    description="Hypothesis-level Slither query filtering detector alerts for a target location.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["VERIFY"],
        capability="static",
        stage=2,
        timeout_s=60.0,
    ),
)
async def query_findings(
    target_path: str,
    file: str,
    contract: str | None = None,
    function: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    cached_resource_uri: str | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(target_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not file.endswith(".sol"):
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"Slither only analyzes .sol files, got '{file}'",
            }
        )

    parsed: dict[str, Any] | None = None
    resource_uri = cached_resource_uri
    digest: str | None = None

    if cached_resource_uri:
        try:
            raw_text = artifact_store.read_uri(cached_resource_uri)
            parsed = json.loads(raw_text)
        except Exception:
            parsed = None

    if parsed is None:
        rc, parsed, stderr, timed_out = await _exec_slither_json(resolved, timeout_s=55.0)
        if timed_out:
            return _make_result(
                {"status": "failed", "error_code": "SLITHER_TIMEOUT", "message": stderr},
                is_error=True,
            )
        if parsed is None:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "SLITHER_EXECUTION_ERROR",
                    "recoverable": True,
                    "message": stderr or f"Slither exited with code {rc}",
                },
                is_error=True,
            )
        resource_uri, digest = artifact_store.save_json("slither_query.json", parsed)

    all_findings = filter_slither_detectors(parsed)
    matched = filter_findings_by_location(
        all_findings,
        file=file,
        contract=contract,
        function=function,
        line_start=line_start,
        line_end=line_end,
    )
    return _make_result(
        {
            "status": "ok",
            "tool_version": detect_binary_version("slither"),
            "matched_count": len(matched),
            "findings": matched,
            "resource_uri": resource_uri,
            "sha256": digest,
        }
    )


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
