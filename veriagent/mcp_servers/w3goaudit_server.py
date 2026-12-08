"""Isolated stdio MCP server for W3GoAudit static analysis & semantic extraction (ADR D1, D2, D9).

Wraps the real `w3goaudit` binary (https://github.com/th13vn/w3goaudit):
- `w3goaudit.run_scan`: project-level WQL static scan in RECON (`capability="static"`, `stage=2`).
- `w3goaudit.query_findings`: hypothesis-level finding query in VERIFY
  (`capability="static"`, `stage=2`).
- `w3goaudit.get_auth_and_workflows`: semantic authorization facts & bounded workflow evidence in
  RECON/VERIFY (`capability="structure"`, `stage=1`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.mcpserver import Context, MCPServer

from veriagent.mcp_servers.common import (
    ArtifactStore,
    file_uri_to_path,
    get_env_workspace_roots,
    resolve_within_roots,
    run_subprocess_isolated,
    veriagent_meta,
)
from veriagent.schemas.ids import new_run_id

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}
_CONFIDENCE_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_SEVERITY_CANONICAL: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
}
_CONFIDENCE_CANONICAL: dict[str, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}
_EXCLUDED_SOL_DIRS = frozenset(
    {".git", "node_modules", "lib", "out", "cache", "artifacts", ".veriagent"}
)

_TEMPLATE_EXEC_RE = re.compile(
    r"Executing template:\s*(.+?)\s*\(ID:\s*([A-Za-z0-9_.-]+)(?:,\s*Scope:\s*[^)]+)?\)"
)
_SEVERITY_HEADER_RE = re.compile(
    r"^\s*(?:[^\w\s]+\s*)?(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)\s*\((\d+)\s+findings?\)\s*$",
    re.IGNORECASE,
)
_FINDING_ITEM_RE = re.compile(r"^\s*(\d+)\.\s+(.+?)\s*$")
_LOCATION_LINE_RE = re.compile(
    r"^Location:\s*(.+?)(?::(\d+))?(?:\s+in\s+([A-Za-z0-9_.$<>]+)\s*(?:\([^)]*\))?)?\s*$"
)
_CONFIDENCE_LINE_RE = re.compile(r"^Confidence:\s*(HIGH|MEDIUM|LOW)\b", re.IGNORECASE)
_FIX_HERE_RE = re.compile(r"fix-here:\s*([A-Za-z0-9_.$]+)")
_VIA_RE = re.compile(r"via\s+(.+)$")

_CACHED_VERSION: dict[str, str] = {}

artifact_store = ArtifactStore()
server = MCPServer(name="w3goaudit", version="0.1.0", log_level="WARNING")


def find_w3goaudit_binary() -> str | None:
    """Locate the `w3goaudit` executable across env, PATH, and standard Go bin directories."""
    exe_name = "w3goaudit.exe" if os.name == "nt" else "w3goaudit"

    env_bin = os.environ.get("W3GOAUDIT_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return str(candidate)

    in_path = shutil.which("w3goaudit")
    if in_path:
        return in_path

    candidates: list[Path] = []
    gobin = os.environ.get("GOBIN")
    if gobin:
        candidates.append(Path(gobin) / exe_name)
    gopath = os.environ.get("GOPATH")
    if gopath:
        for entry in gopath.split(os.pathsep):
            if entry.strip():
                candidates.append(Path(entry.strip()) / "bin" / exe_name)
    candidates.append(Path.home() / "go" / "bin" / exe_name)

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def detect_w3goaudit_version(binary_path: str | None = None) -> str:
    """Return cached `w3goaudit version` string or 'unavailable'."""
    resolved = binary_path or find_w3goaudit_binary()
    if not resolved:
        return "unavailable"
    if resolved in _CACHED_VERSION:
        return _CACHED_VERSION[resolved]
    try:
        proc = subprocess.run(
            [resolved, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        lines = [ln.strip() for ln in (proc.stdout or proc.stderr).splitlines() if ln.strip()]
        version = lines[0] if lines else "unknown"
    except Exception:
        version = "unknown"
    _CACHED_VERSION[resolved] = version
    return version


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


def _has_solidity_files(resolved: Path) -> bool:
    if resolved.is_file():
        return resolved.suffix.lower() == ".sol"
    if resolved.is_dir():
        for p in resolved.rglob("*.sol"):
            if p.is_file() and not (_EXCLUDED_SOL_DIRS & set(p.relative_to(resolved).parts)):
                return True
    return False


def _relativize_path(raw_path: str, workspace_root: Path | None) -> str:
    cleaned = raw_path.strip()
    if not cleaned:
        return ""
    if workspace_root is not None:
        try:
            cand = Path(cleaned)
            if cand.is_absolute():
                rel = cand.resolve().relative_to(workspace_root.resolve())
                return rel.as_posix()
            ws_norm = workspace_root.resolve().as_posix().rstrip("/")
            cand_norm = cleaned.replace("\\", "/")
            if cand_norm.lower().startswith(ws_norm.lower() + "/"):
                return cand_norm[len(ws_norm) + 1 :]
        except Exception:
            pass
    return cleaned.replace("\\", "/").lstrip("./")


def _slugify_detector(title: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", title.strip()).strip("-").upper()
    return slug[:64] or "W3GOAUDIT-FINDING"


def _matches_scope_files(
    file_path: str,
    scope_files: list[str] | None,
    *,
    extra_refs: list[str] | None = None,
) -> bool:
    if not scope_files:
        return False
    norm_f = file_path.replace("\\", "/").strip().lstrip("./").lower()
    base_f = norm_f.rsplit("/", 1)[-1] if norm_f else ""
    stem_f = base_f[:-4] if base_f.endswith(".sol") else base_f
    extra_low = [r.strip().lower() for r in (extra_refs or []) if r and r.strip()]

    for raw in scope_files:
        norm_s = raw.replace("\\", "/").strip().lstrip("./").lower()
        if not norm_s:
            continue
        base_s = norm_s.rsplit("/", 1)[-1]
        stem_s = base_s[:-4] if base_s.endswith(".sol") else base_s
        if norm_f and (
            norm_f == norm_s
            or norm_f.endswith(f"/{norm_s}")
            or base_f == base_s
            or (stem_f and stem_f == stem_s)
        ):
            return True
        if stem_s and any(
            ref == stem_s or ref.startswith(f"{stem_s}.") or f"{stem_s}." in ref
            for ref in extra_low
        ):
            return True
    return False


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def parse_w3goaudit_console_findings(
    stdout: str,
    *,
    workspace_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `w3goaudit -q -v --no-color` output into normalized findings and main contracts."""
    clean = _strip_ansi(stdout)
    lines = clean.splitlines()

    title_to_id: dict[str, str] = {}
    for line in lines:
        m = _TEMPLATE_EXEC_RE.search(line)
        if m:
            title_to_id[m.group(1).strip().lower()] = m.group(2).strip()

    main_contracts: list[dict[str, Any]] = []
    source_to_contract: dict[str, str] = {}
    findings: list[dict[str, Any]] = []

    section: str | None = None
    cur_contract: dict[str, Any] | None = None
    cur_severity: str = "Medium"
    cur_item: dict[str, Any] | None = None
    in_details = False

    def _flush_item() -> None:
        nonlocal cur_item, in_details
        if cur_item is None:
            return
        title = cur_item["title"]
        detector = title_to_id.get(title.lower()) or _slugify_detector(title)
        rel_file = _relativize_path(cur_item.get("file", ""), workspace_root)
        line_num = cur_item.get("line")
        contract_name = cur_item.get("contract")
        function_name = cur_item.get("function")
        fix_here = cur_item.get("fix_here")
        via = cur_item.get("via")

        if not contract_name and fix_here and "." in fix_here:
            contract_name = fix_here.split(".", 1)[0]
        if not contract_name and rel_file:
            contract_name = source_to_contract.get(rel_file.lower())

        details_text = " ".join(cur_item.get("details_lines", [])).strip()
        findings.append(
            {
                "detector": detector,
                "title": title,
                "impact": cur_item["impact"],
                "confidence": cur_item.get("confidence") or "Medium",
                "location": {
                    "file": rel_file,
                    "contract": contract_name or None,
                    "function": function_name or None,
                    "lines": [line_num, line_num] if isinstance(line_num, int) else [],
                },
                "description": (details_text or title)[:280],
                "via": via,
                "fix_here": fix_here,
            }
        )
        cur_item = None
        in_details = False

    for raw_line in lines:
        stripped = raw_line.strip()

        if stripped.startswith("── Main Contracts"):
            _flush_item()
            section = "main_contracts"
            cur_contract = None
            continue
        if stripped.startswith("── Findings"):
            _flush_item()
            section = "findings"
            continue
        if stripped.startswith("══") and section == "findings":
            _flush_item()
            section = None
            continue

        if section == "main_contracts":
            if not stripped:
                continue
            if stripped.startswith("Source:"):
                if cur_contract is not None:
                    rel_src = _relativize_path(stripped[len("Source:") :].strip(), workspace_root)
                    cur_contract["source"] = rel_src
                    if rel_src and cur_contract.get("name"):
                        source_to_contract.setdefault(rel_src.lower(), str(cur_contract["name"]))
            elif stripped.startswith("Version:"):
                if cur_contract is not None:
                    cur_contract["version"] = stripped[len("Version:") :].strip()
            elif stripped.startswith("Entry Points:"):
                if cur_contract is not None:
                    with_num = stripped[len("Entry Points:") :].strip()
                    if with_num.isdigit():
                        cur_contract["entry_points"] = int(with_num)
            elif not stripped.startswith("──"):
                cur_contract = {"name": stripped}
                main_contracts.append(cur_contract)
            continue

        if section != "findings":
            continue

        if not stripped:
            in_details = False
            continue
        if set(stripped) <= {"─", "-", "═", "="}:
            continue

        sev_match = _SEVERITY_HEADER_RE.match(stripped)
        if sev_match:
            _flush_item()
            cur_severity = _SEVERITY_CANONICAL.get(sev_match.group(1).lower(), "Medium")
            continue

        item_match = _FINDING_ITEM_RE.match(raw_line)
        if item_match and not in_details:
            _flush_item()
            cur_item = {
                "title": item_match.group(2).strip(),
                "impact": cur_severity,
                "confidence": "Medium",
                "file": "",
                "line": None,
                "contract": None,
                "function": None,
                "via": None,
                "fix_here": None,
                "details_lines": [],
            }
            continue

        if cur_item is None:
            continue

        loc_match = _LOCATION_LINE_RE.match(stripped)
        if loc_match:
            in_details = False
            cur_item["file"] = loc_match.group(1).strip()
            if loc_match.group(2) and loc_match.group(2).isdigit():
                cur_item["line"] = int(loc_match.group(2))
            if loc_match.group(3):
                fn_raw = loc_match.group(3).strip()
                if "." in fn_raw:
                    c_part, f_part = fn_raw.rsplit(".", 1)
                    cur_item["contract"] = c_part
                    cur_item["function"] = f_part
                else:
                    cur_item["function"] = fn_raw
            continue

        fix_match = _FIX_HERE_RE.search(stripped)
        if fix_match:
            in_details = False
            cur_item["fix_here"] = fix_match.group(1).strip()
            continue

        if "via " in stripped and ("↳" in stripped or stripped.startswith("via ")):
            in_details = False
            via_match = _VIA_RE.search(stripped)
            if via_match:
                cur_item["via"] = via_match.group(1).strip()[:280]
            continue

        conf_match = _CONFIDENCE_LINE_RE.match(stripped)
        if conf_match:
            in_details = False
            cur_item["confidence"] = _CONFIDENCE_CANONICAL.get(
                conf_match.group(1).lower(), "Medium"
            )
            continue

        if stripped.startswith("Details:"):
            in_details = True
            detail_body = stripped[len("Details:") :].strip()
            if detail_body:
                cur_item["details_lines"].append(detail_body)
            continue

        if in_details:
            cur_item["details_lines"].append(stripped)

    _flush_item()

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, int | None]] = set()
    for item in findings:
        loc = item["location"]
        lines_list = loc.get("lines") or []
        first_line = int(lines_list[0]) if lines_list else None
        key = (
            str(item.get("detector", "")),
            str(loc.get("file", "")),
            str(loc.get("contract") or ""),
            str(loc.get("function") or ""),
            first_line,
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)

    return deduped, main_contracts


def normalize_w3goaudit_findings_json(
    raw: dict[str, Any] | list[Any],
    *,
    workspace_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Normalize cached artifact or upstream `findings.json` into standard VeriAgent alert dicts."""
    items: list[Any]
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("findings"), list):
            items = raw["findings"]
        elif isinstance(raw.get("results"), list):
            items = raw["results"]
        else:
            items = []
    else:
        return []

    normalized: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        # Already normalized by `parse_w3goaudit_console_findings`
        if "detector" in item and isinstance(item.get("location"), dict):
            normalized.append(item)
            continue

        detector = str(
            item.get("template_id")
            or item.get("templateId")
            or item.get("id")
            or item.get("rule_id")
            or _slugify_detector(str(item.get("title") or item.get("name") or "finding"))
        )
        title = str(item.get("title") or item.get("name") or detector)
        sev_raw = str(item.get("severity") or item.get("impact") or "medium").lower()
        conf_raw = str(item.get("confidence") or "medium").lower()
        raw_file = str(
            item.get("file") or item.get("sourceFile") or item.get("location_file") or ""
        )
        line_val = item.get("line") or item.get("startLine")
        end_line = item.get("endLine") or line_val
        lines_list: list[int] = []
        if isinstance(line_val, int):
            lines_list = [line_val, int(end_line) if isinstance(end_line, int) else line_val]

        normalized.append(
            {
                "detector": detector,
                "title": title,
                "impact": _SEVERITY_CANONICAL.get(sev_raw, "Medium"),
                "confidence": _CONFIDENCE_CANONICAL.get(conf_raw, "Medium"),
                "location": {
                    "file": _relativize_path(raw_file, workspace_root),
                    "contract": item.get("contract") or item.get("contractName") or None,
                    "function": item.get("function") or item.get("functionName") or None,
                    "lines": lines_list,
                },
                "description": str(item.get("description") or item.get("details") or title).strip()[
                    :280
                ],
                "via": item.get("via"),
                "fix_here": item.get("fix_here") or item.get("fixHere"),
            }
        )
    return normalized


def filter_w3goaudit_findings_by_location(
    findings: list[dict[str, Any]],
    *,
    file: str,
    contract: str | None = None,
    function: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
) -> list[dict[str, Any]]:
    """Filter normalized W3GoAudit findings intersecting a hypothesis target location."""
    norm_target = file.replace("\\", "/").lstrip("./")
    target_base = norm_target.rsplit("/", 1)[-1]
    target_stem = target_base[:-4] if target_base.endswith(".sol") else target_base
    fn_base = function.split("(")[0].strip() if function else None
    matched: list[dict[str, Any]] = []

    for finding in findings:
        loc = finding.get("location", {})
        f_file = str(loc.get("file", "")).replace("\\", "/").lstrip("./")
        file_matches = bool(f_file) and (
            f_file == norm_target
            or f_file.endswith(f"/{norm_target}")
            or norm_target.endswith(f"/{f_file}")
            or (("/" not in norm_target) and f_file.rsplit("/", 1)[-1] == target_base)
        )

        if file_matches:
            if (
                contract
                and loc.get("contract")
                and str(loc["contract"]).lower() != contract.lower()
            ):
                continue
            if (
                fn_base
                and loc.get("function")
                and str(loc["function"]).split("(")[0].lower() != fn_base.lower()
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
            continue

        # Also support inherited/library sinks traced back via `fix_here`
        fix_here = str(finding.get("fix_here") or "").strip()
        if fix_here and "." in fix_here:
            fh_contract, fh_fn = fix_here.split(".", 1)
            fh_fn_base = fh_fn.split("(")[0].strip()
            expected_contract = contract or target_stem
            if (
                expected_contract
                and fh_contract.lower() == expected_contract.lower()
                and (not fn_base or fh_fn_base.lower() == fn_base.lower())
            ):
                matched.append(finding)

    return matched


def _parse_w3_id(raw_id: str, workspace_root: Path | None) -> tuple[str, str | None, str | None]:
    """Parse canonical W3GoAudit ID `path#Contract.func(args)` into `(rel_file, contract, sig)`."""
    if not raw_id:
        return ("", None, None)
    if "#" not in raw_id:
        return (_relativize_path(raw_id, workspace_root), None, None)
    path_part, sym_part = raw_id.split("#", 1)
    rel_file = _relativize_path(path_part, workspace_root)
    if "." in sym_part:
        contract_name, fn_sig = sym_part.split(".", 1)
        return (rel_file, contract_name, fn_sig)
    return (rel_file, sym_part, None)


def _fn_base_name(sig: str | None) -> str:
    if not sig:
        return ""
    return sig.split("(", 1)[0].strip()


def _matches_target_symbol(
    *,
    item_file: str,
    item_contract: str | None,
    item_fn_sig: str | None,
    file: str | None,
    contract: str | None,
    function: str | None,
) -> bool:
    if file:
        norm_t = file.replace("\\", "/").lstrip("./").lower()
        norm_f = item_file.replace("\\", "/").lstrip("./").lower()
        t_base = norm_t.rsplit("/", 1)[-1]
        if not (
            norm_f == norm_t
            or norm_f.endswith(f"/{norm_t}")
            or norm_t.endswith(f"/{norm_f}")
            or (("/" not in norm_t) and norm_f.rsplit("/", 1)[-1] == t_base)
        ):
            return False
    if contract and (not item_contract or item_contract.lower() != contract.lower()):
        return False
    if function:
        want_base = _fn_base_name(function).lower()
        have_base = _fn_base_name(item_fn_sig).lower()
        if not have_base or have_base != want_base:
            return False
    return True


def resolve_db_function_ids(
    db_json: dict[str, Any],
    *,
    file: str | None = None,
    contract: str | None = None,
    function: str | None = None,
    workspace_root: Path | None = None,
) -> list[str]:
    """Resolve `(file, contract, function)` to exact canonical `functionId` strings in `db.json`."""
    if not function:
        return []
    found: list[str] = []
    seen: set[str] = set()

    sem = db_json.get("semantics") or {}
    for fact in sem.get("authorizationFacts") or []:
        if not isinstance(fact, dict):
            continue
        fn_id = str(fact.get("functionId") or fact.get("id") or "")
        if not fn_id or fn_id in seen:
            continue
        rel_f, c_name, fn_sig = _parse_w3_id(fn_id, workspace_root)
        if _matches_target_symbol(
            item_file=rel_f,
            item_contract=c_name,
            item_fn_sig=fn_sig,
            file=file,
            contract=contract,
            function=function,
        ):
            seen.add(fn_id)
            found.append(fn_id)

    return found


def _build_visibility_index(
    db_json: dict[str, Any],
    workspace_root: Path | None,
) -> dict[tuple[str, str, str], str]:
    """Map `(rel_file_low, contract_low, fn_base_low)` -> Solidity visibility."""
    vis_index: dict[tuple[str, str, str], str] = {}
    contracts = db_json.get("contracts") or {}
    values = contracts.values() if isinstance(contracts, dict) else contracts
    for contract_obj in values:
        if not isinstance(contract_obj, dict):
            continue
        c_name = str(contract_obj.get("name") or "")
        c_file = _relativize_path(str(contract_obj.get("sourceFile") or ""), workspace_root)
        for fn in contract_obj.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            fn_name = _fn_base_name(str(fn.get("name") or fn.get("signature") or ""))
            vis = str(fn.get("visibility") or "").lower()
            if c_name and fn_name and vis:
                vis_index[(c_file.lower(), c_name.lower(), fn_name.lower())] = vis
    return vis_index


def _collect_workflow_root_fn_ids(db_json: dict[str, Any]) -> set[str]:
    wf = db_json.get("workflows") or {}
    roots = wf.get("roots") if isinstance(wf, dict) else []
    ids: set[str] = set()
    if isinstance(roots, list):
        for root in roots:
            if not isinstance(root, dict):
                continue
            fn_id = root.get("functionId") or root.get("entryFunctionId")
            if isinstance(fn_id, str) and fn_id:
                ids.add(fn_id)
            root_id = str(root.get("id") or "")
            if "@root:" in root_id:
                ids.add(root_id.split("@root:", 1)[1])
    return ids


def _has_public_caller_in_call_graph(
    db_json: dict[str, Any],
    target_fn_ids: set[str],
    vis_index: dict[tuple[str, str, str], str],
    workspace_root: Path | None,
) -> bool:
    """BFS backwards along `callGraph` to check if any public/external caller reaches target."""
    cg = db_json.get("callGraph")
    if not isinstance(cg, dict) or not target_fn_ids:
        return False

    reverse_adj: dict[str, set[str]] = {}
    edges = cg.get("edges")
    if isinstance(edges, list):
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            src = str(edge.get("from") or edge.get("caller") or edge.get("source") or "")
            dst = str(edge.get("to") or edge.get("callee") or edge.get("target") or "")
            if src and dst:
                reverse_adj.setdefault(dst, set()).add(src)
    else:
        for caller, callees in cg.items():
            if not isinstance(caller, str):
                continue
            if isinstance(callees, list):
                for callee in callees:
                    if isinstance(callee, str):
                        reverse_adj.setdefault(callee, set()).add(caller)
                    elif isinstance(callee, dict):
                        target = str(callee.get("to") or callee.get("callee") or "")
                        if target:
                            reverse_adj.setdefault(target, set()).add(caller)

    visited: set[str] = set(target_fn_ids)
    queue: list[str] = list(target_fn_ids)
    while queue:
        cur = queue.pop(0)
        for caller in reverse_adj.get(cur, ()):
            if caller in visited:
                continue
            visited.add(caller)
            rel_f, c_name, fn_sig = _parse_w3_id(caller, workspace_root)
            vis = vis_index.get(
                (rel_f.lower(), (c_name or "").lower(), _fn_base_name(fn_sig).lower())
            )
            if vis in {"public", "external"}:
                return True
            queue.append(caller)
    return False


def extract_auth_and_workflow_summary(
    db_json: dict[str, Any],
    evidence_json: dict[str, Any] | None = None,
    *,
    file: str | None = None,
    contract: str | None = None,
    function: str | None = None,
    scope_files: list[str] | None = None,
    workspace_root: Path | None = None,
    max_entries: int = 25,
    max_workflows: int = 12,
) -> dict[str, Any]:
    """Build compact auth/workflow summary (plus CODE_TRACE verdict fields in VERIFY)."""
    vis_index = _build_visibility_index(db_json, workspace_root)
    workflow_root_ids = _collect_workflow_root_fn_ids(db_json)
    sem = db_json.get("semantics") or {}
    raw_facts = sem.get("authorizationFacts") or []

    all_entries: list[dict[str, Any]] = []
    matched_fn_ids: set[str] = set()

    for fact in raw_facts:
        if not isinstance(fact, dict):
            continue
        if fact.get("scopeKind") and fact.get("scopeKind") != "function":
            continue
        fn_id = str(fact.get("functionId") or fact.get("id") or "")
        rel_f, c_name, fn_sig = _parse_w3_id(fn_id, workspace_root)
        fn_base = _fn_base_name(fn_sig)
        vis = vis_index.get((rel_f.lower(), (c_name or "").lower(), fn_base.lower()))

        entry = {
            "file": rel_f,
            "contract": c_name,
            "function": fn_base or fn_sig,
            "signature": fn_sig,
            "visibility": vis,
            "verdict": str(fact.get("verdict") or "unknown").lower(),
            "principal_kind": str(fact.get("principalKind") or "unknown"),
            "dominance": str(fact.get("dominance") or "unknown"),
            "reasons": list(fact.get("reasons") or [])[:5],
            "initializer_entry": bool(fact.get("initializerEntry"))
            if fact.get("initializerEntry") is not None
            else None,
            "first_call_takeover": fact.get("firstCallTakeover"),
            "_fn_id": fn_id,
        }

        if function or contract or file:
            if _matches_target_symbol(
                item_file=rel_f,
                item_contract=c_name,
                item_fn_sig=fn_sig,
                file=file,
                contract=contract,
                function=function,
            ):
                all_entries.append(entry)
                if fn_id:
                    matched_fn_ids.add(fn_id)
        else:
            all_entries.append(entry)

    # Sort: scope_files first, then actionable auth findings (unprotected / takeover / protected)
    def _entry_rank(item: dict[str, Any]) -> tuple[int, int, str, str]:
        in_scope = 0 if _matches_scope_files(str(item.get("file") or ""), scope_files) else 1
        verdict = str(item.get("verdict") or "unknown")
        takeover = str(item.get("first_call_takeover") or "").lower() == "possible"
        if verdict == "unprotected" or takeover:
            v_rank = 0
        elif verdict == "protected":
            v_rank = 1
        else:
            v_rank = 2
        return (in_scope, v_rank, str(item.get("contract") or ""), str(item.get("function") or ""))

    all_entries.sort(key=_entry_rank)
    compact_auth = [
        {k: v for k, v in e.items() if k != "_fn_id" and v is not None}
        for e in all_entries[:max_entries]
    ]

    # Summarize workflow evidence flows (preferring `extract evidence` when available)
    workflows_out: list[dict[str, Any]] = []
    evidence_roots = (evidence_json or {}).get("roots") or []
    if isinstance(evidence_roots, list) and evidence_roots:
        for root in evidence_roots:
            if not isinstance(root, dict):
                continue
            r_file, r_contract, r_sig = _parse_w3_id(
                str(root.get("functionId") or ""), workspace_root
            )
            for flow in root.get("flows") or []:
                if not isinstance(flow, dict):
                    continue
                conditions = [
                    str(c.get("expression") or c.get("text") or c.get("kind") or "")[:120]
                    for c in (flow.get("conditions") or [])[:4]
                    if isinstance(c, dict)
                ]
                workflows_out.append(
                    {
                        "file": r_file,
                        "contract": r_contract,
                        "function": _fn_base_name(r_sig) or r_sig,
                        "flow_number": flow.get("number"),
                        "result": flow.get("result"),
                        "status": flow.get("status"),
                        "step_count": len(flow.get("steps") or []),
                        "conditions": [c for c in conditions if c],
                        "state_writes": len(flow.get("stateWrites") or []),
                    }
                )
                if len(workflows_out) >= max_workflows:
                    break
            if len(workflows_out) >= max_workflows:
                break
    else:
        wf_roots = (db_json.get("workflows") or {}).get("roots") or []
        scored_roots: list[tuple[int, dict[str, Any]]] = []
        for root in wf_roots:
            if not isinstance(root, dict):
                continue
            raw_id = str(root.get("functionId") or root.get("id") or "")
            if "@root:" in raw_id:
                raw_id = raw_id.split("@root:", 1)[1]
            r_file, r_contract, r_sig = _parse_w3_id(raw_id, workspace_root)
            if (file or contract or function) and not _matches_target_symbol(
                item_file=r_file,
                item_contract=r_contract,
                item_fn_sig=r_sig,
                file=file,
                contract=contract,
                function=function,
            ):
                continue
            prio = 0 if _matches_scope_files(r_file, scope_files) else 1
            scored_roots.append(
                (
                    prio,
                    {
                        "file": r_file,
                        "contract": r_contract,
                        "function": _fn_base_name(r_sig) or r_sig,
                        "signature": r_sig,
                        "category": root.get("category"),
                    },
                )
            )
        scored_roots.sort(key=lambda pair: (pair[0], str(pair[1].get("contract") or "")))
        workflows_out = [item for _, item in scored_roots[:max_workflows]]

    result: dict[str, Any] = {
        "authorization_count": len(all_entries),
        "authorization": compact_auth,
        "workflow_count": len(workflows_out),
        "workflows": workflows_out,
    }

    # Hypothesis-level CODE_TRACE fields ONLY when a specific function is queried (VERIFY).
    if function:
        verdicts = [str(e.get("verdict") or "unknown") for e in all_entries]
        if verdicts and all(v == "protected" for v in verdicts):
            auth_verdict = "protected"
        elif any(v == "unprotected" for v in verdicts):
            auth_verdict = "unprotected"
        else:
            auth_verdict = "unknown"

        guard_proved = auth_verdict == "protected"
        guard_blocks_attack = auth_verdict == "protected"

        is_direct_entry = any(
            e.get("visibility") in {"public", "external"}
            or e.get("_fn_id") in workflow_root_ids
            or bool(e.get("initializer_entry"))
            for e in all_entries
        )
        has_evidence_flows = bool(evidence_roots)
        has_public_caller = _has_public_caller_in_call_graph(
            db_json, matched_fn_ids, vis_index, workspace_root
        )

        reachable_from_public: bool | None
        if is_direct_entry or has_evidence_flows or has_public_caller:
            reachable_from_public = True
        elif all_entries and all(e.get("visibility") == "private" for e in all_entries):
            reachable_from_public = False
        else:
            reachable_from_public = None

        result["auth_verdict"] = auth_verdict
        result["guard_proved"] = guard_proved
        result["guard_blocks_attack"] = guard_blocks_attack
        if reachable_from_public is not None:
            result["reachable_from_public"] = reachable_from_public

        result["summary"] = {
            "file": file,
            "contract": contract,
            "function": function,
            "auth_verdict": auth_verdict,
            "reachable_from_public": reachable_from_public,
            "guard_proved": guard_proved,
            "matched_functions": len(all_entries),
            "flow_count": len(workflows_out),
            "authorization": compact_auth[:5],
        }
    else:
        unprotected_sample = [
            f"{e['contract']}.{e['function']}"
            for e in compact_auth
            if e.get("verdict") == "unprotected" or e.get("first_call_takeover") == "possible"
        ][:10]
        protected_sample = [
            f"{e['contract']}.{e['function']}"
            for e in compact_auth
            if e.get("verdict") == "protected"
        ][:10]
        result["summary"] = {
            "total_functions_analyzed": len(all_entries),
            "unprotected_or_takeover_entry_points": unprotected_sample,
            "protected_functions": protected_sample,
            "workflow_root_count": len(workflows_out),
        }

    return result


async def _exec_w3goaudit_scan(
    target_path: Path,
    *,
    severity: str | None = None,
    min_severity: str | None = None,
    workspace_root: Path | None = None,
    timeout_s: float = 110.0,
) -> tuple[int, str, str, bool, str | None]:
    binary = find_w3goaudit_binary()
    if not binary:
        return (-1, "", "w3goaudit binary not found in PATH or ~/go/bin", False, None)

    cmd = [binary, str(target_path), "-q", "-v", "--no-color"]
    if severity:
        cmd.extend(["-s", severity])
    if min_severity:
        cmd.extend(["-m", min_severity])

    if workspace_root is not None and workspace_root.is_dir():
        cwd = workspace_root
    else:
        cwd = target_path if target_path.is_dir() else target_path.parent
    rc, stdout, stderr, timed_out = await run_subprocess_isolated(
        cmd,
        cwd=cwd,
        env={"NO_COLOR": "1"},
        timeout_s=timeout_s,
    )
    if (
        not timed_out
        and rc != 0
        and ".w3goaudit" in f"{stdout}\n{stderr}".lower()
        and any(
            marker in f"{stdout}\n{stderr}".lower()
            for marker in ("access is denied", "permission denied")
        )
    ):
        with tempfile.TemporaryDirectory(prefix="veriagent_w3home_") as tmp_home:
            rc, stdout, stderr, timed_out = await run_subprocess_isolated(
                cmd,
                cwd=cwd,
                env={"NO_COLOR": "1", "USERPROFILE": tmp_home, "HOME": tmp_home},
                timeout_s=timeout_s,
            )
    return (rc, stdout, stderr, timed_out, binary)


async def _exec_w3goaudit_build_and_extract(
    target_path: Path,
    *,
    file: str | None = None,
    contract: str | None = None,
    function: str | None = None,
    max_flows: int = 8,
    workspace_root: Path | None = None,
    timeout_s: float = 80.0,
) -> tuple[int, dict[str, Any] | None, dict[str, Any] | None, str, bool, str | None]:
    binary = find_w3goaudit_binary()
    if not binary:
        return (-1, None, None, "w3goaudit binary not found in PATH or ~/go/bin", False, None)

    if workspace_root is not None and workspace_root.is_dir():
        cwd = workspace_root
    else:
        cwd = target_path if target_path.is_dir() else target_path.parent
    with tempfile.TemporaryDirectory(prefix="veriagent_w3goaudit_") as tmp_dir:
        db_path = Path(tmp_dir) / "database.json"
        build_cmd = [binary, "build", str(target_path), "-o", str(db_path)]
        rc, _, stderr, timed_out = await run_subprocess_isolated(
            build_cmd,
            cwd=cwd,
            env={"NO_COLOR": "1"},
            timeout_s=timeout_s,
        )
        if timed_out:
            return (rc, None, None, stderr, True, binary)
        if rc != 0 or not db_path.is_file():
            return (
                rc,
                None,
                None,
                stderr or f"w3goaudit build exited with code {rc}",
                False,
                binary,
            )

        try:
            db_json = json.loads(db_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return (
                -1,
                None,
                None,
                f"Failed to parse w3goaudit database JSON: {exc}",
                False,
                binary,
            )

        evidence_json: dict[str, Any] | None = None
        if function:
            fn_ids = resolve_db_function_ids(
                db_json,
                file=file,
                contract=contract,
                function=function,
                workspace_root=workspace_root,
            )
            query_target = fn_ids[0] if fn_ids else _fn_base_name(function)
            extract_cmd = [
                binary,
                "extract",
                "evidence",
                "--function",
                query_target,
                "--db",
                str(db_path),
                "--max-flows",
                str(max(1, min(int(max_flows), 32))),
                "--format=json",
            ]
            e_rc, e_stdout, _, e_timed_out = await run_subprocess_isolated(
                extract_cmd,
                cwd=cwd,
                env={"NO_COLOR": "1"},
                timeout_s=min(30.0, timeout_s),
            )
            if not e_timed_out and e_rc == 0 and e_stdout.strip():
                try:
                    parsed_ev = json.loads(e_stdout)
                    if isinstance(parsed_ev, dict):
                        evidence_json = parsed_ev
                except json.JSONDecodeError:
                    evidence_json = None

        return (0, db_json, evidence_json, stderr, False, binary)


@server.resource("veriagent://runs/{run_id}/{artifact}")
def read_run_artifact(run_id: str, artifact: str) -> str:
    """Serve offloaded large W3GoAudit outputs via MCP resource URI."""
    return artifact_store.read_uri(f"veriagent://runs/{run_id}/{artifact}")


@server.tool(
    name="run_scan",
    description=(
        "Run W3GoAudit Tree-sitter/WQL static security scan across Solidity sources "
        "(independent static engine alongside Slither)."
    ),
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON"],
        capability="static",
        stage=2,
        timeout_s=120.0,
    ),
)
async def run_scan(
    target_path: str = ".",
    severity: str | None = None,
    min_severity: str | None = None,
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

    if not resolved.exists() or not _has_solidity_files(resolved):
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"No Solidity (.sol) files found under '{target_path}'",
            }
        )

    workspace_root = roots[0] if roots else None
    rc, stdout, stderr, timed_out, binary = await _exec_w3goaudit_scan(
        resolved,
        severity=severity,
        min_severity=min_severity,
        workspace_root=workspace_root,
        timeout_s=110.0,
    )
    if binary is None:
        return _make_result(
            {
                "status": "failed",
                "error_code": "W3GOAUDIT_NOT_FOUND",
                "recoverable": False,
                "message": stderr,
            },
            is_error=True,
        )
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "W3GOAUDIT_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if rc != 0 and "── Findings" not in stdout:
        return _make_result(
            {
                "status": "failed",
                "error_code": "W3GOAUDIT_EXECUTION_ERROR",
                "recoverable": True,
                "message": stderr or f"w3goaudit exited with code {rc}",
            },
            is_error=True,
        )

    all_findings, main_contracts = parse_w3goaudit_console_findings(
        stdout,
        workspace_root=workspace_root,
    )

    in_scope_count = sum(
        1
        for f in all_findings
        if _matches_scope_files(
            str(f.get("location", {}).get("file", "")),
            scope_files,
            extra_refs=[str(f.get("fix_here") or ""), str(f.get("via") or "")],
        )
    )
    all_findings.sort(
        key=lambda f: (
            0
            if _matches_scope_files(
                str(f.get("location", {}).get("file", "")),
                scope_files,
                extra_refs=[str(f.get("fix_here") or ""), str(f.get("via") or "")],
            )
            else 1,
            _SEVERITY_RANK.get(str(f.get("impact", "")).lower(), 9),
            _CONFIDENCE_RANK.get(str(f.get("confidence", "")).lower(), 9),
            str(f.get("detector", "")),
        )
    )
    cap = max(1, min(int(max_findings), 100))
    selected = all_findings[:cap]

    tool_version = detect_w3goaudit_version(binary)
    run_id = new_run_id()
    uri, digest = artifact_store.save_json(
        "w3goaudit_scan.json",
        {
            "tool_version": tool_version,
            "target": target_path,
            "main_contracts": main_contracts,
            "findings": all_findings,
            "raw_stdout": stdout,
        },
        run_id=run_id,
    )
    return _make_result(
        {
            "status": "ok",
            "tool_version": tool_version,
            "main_contracts": main_contracts[:20],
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
    description=(
        "Hypothesis-level W3GoAudit query filtering static WQL findings for a target location."
    ),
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

    if not file.lower().endswith(".sol"):
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"W3GoAudit only analyzes .sol files, got '{file}'",
            }
        )

    workspace_root = roots[0] if roots else None
    all_findings: list[dict[str, Any]] | None = None
    resource_uri = cached_resource_uri
    digest: str | None = None
    tool_version = detect_w3goaudit_version()

    if cached_resource_uri:
        try:
            cached_payload = json.loads(artifact_store.read_uri(cached_resource_uri))
            all_findings = normalize_w3goaudit_findings_json(
                cached_payload,
                workspace_root=workspace_root,
            )
            if isinstance(cached_payload, dict) and cached_payload.get("tool_version"):
                tool_version = str(cached_payload["tool_version"])
        except Exception:
            all_findings = None

    if all_findings is None:
        if not resolved.exists() or not _has_solidity_files(resolved):
            return _make_result(
                {
                    "status": "not_applicable",
                    "reason": f"No Solidity (.sol) files found under '{target_path}'",
                }
            )
        rc, stdout, stderr, timed_out, binary = await _exec_w3goaudit_scan(
            resolved,
            workspace_root=workspace_root,
            timeout_s=55.0,
        )
        if binary is None:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "W3GOAUDIT_NOT_FOUND",
                    "recoverable": False,
                    "message": stderr,
                },
                is_error=True,
            )
        if timed_out:
            return _make_result(
                {"status": "failed", "error_code": "W3GOAUDIT_TIMEOUT", "message": stderr},
                is_error=True,
            )
        if rc != 0 and "── Findings" not in stdout:
            return _make_result(
                {
                    "status": "failed",
                    "error_code": "W3GOAUDIT_EXECUTION_ERROR",
                    "recoverable": True,
                    "message": stderr or f"w3goaudit exited with code {rc}",
                },
                is_error=True,
            )
        tool_version = detect_w3goaudit_version(binary)
        all_findings, main_contracts = parse_w3goaudit_console_findings(
            stdout,
            workspace_root=workspace_root,
        )
        resource_uri, digest = artifact_store.save_json(
            "w3goaudit_query.json",
            {
                "tool_version": tool_version,
                "target": target_path,
                "main_contracts": main_contracts,
                "findings": all_findings,
            },
        )

    matched = filter_w3goaudit_findings_by_location(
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
            "tool_version": tool_version,
            "file": file,
            "contract": contract,
            "matched_count": len(matched),
            "line_verified": len(matched) > 0,
            "findings": matched,
            "resource_uri": resource_uri,
            "sha256": digest,
        }
    )


@server.tool(
    name="get_auth_and_workflows",
    description=(
        "Extract W3GoAudit semantic authorization facts (protected/unprotected/takeover) "
        "and bounded call/workflow evidence for entry points or a specific target function."
    ),
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=90.0,
    ),
)
async def get_auth_and_workflows(
    target_path: str = ".",
    file: str | None = None,
    contract: str | None = None,
    function: str | None = None,
    scope_files: list[str] | None = None,
    max_flows: int = 8,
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

    if file and not file.lower().endswith(".sol"):
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"W3GoAudit only analyzes .sol files, got '{file}'",
            }
        )

    if not resolved.exists() or not _has_solidity_files(resolved):
        return _make_result(
            {
                "status": "not_applicable",
                "reason": f"No Solidity (.sol) files found under '{target_path}'",
            }
        )

    workspace_root = roots[0] if roots else None
    rc, db_json, evidence_json, stderr, timed_out, binary = await _exec_w3goaudit_build_and_extract(
        resolved,
        file=file,
        contract=contract,
        function=function,
        max_flows=max_flows,
        workspace_root=workspace_root,
        timeout_s=80.0,
    )
    if binary is None:
        return _make_result(
            {
                "status": "failed",
                "error_code": "W3GOAUDIT_NOT_FOUND",
                "recoverable": False,
                "message": stderr,
            },
            is_error=True,
        )
    if timed_out:
        return _make_result(
            {"status": "failed", "error_code": "W3GOAUDIT_TIMEOUT", "message": stderr},
            is_error=True,
        )
    if db_json is None:
        return _make_result(
            {
                "status": "failed",
                "error_code": "W3GOAUDIT_BUILD_ERROR",
                "recoverable": True,
                "message": stderr or f"w3goaudit build exited with code {rc}",
            },
            is_error=True,
        )

    extracted = extract_auth_and_workflow_summary(
        db_json,
        evidence_json,
        file=file,
        contract=contract,
        function=function,
        scope_files=scope_files,
        workspace_root=workspace_root,
        max_workflows=max(1, min(int(max_flows), 20)),
    )
    tool_version = detect_w3goaudit_version(binary)
    run_id = new_run_id()
    uri, digest = artifact_store.save_json(
        "w3goaudit_auth_workflows.json",
        {
            "tool_version": tool_version,
            "target": target_path,
            "query": {"file": file, "contract": contract, "function": function},
            "extracted": extracted,
            "evidence": evidence_json,
        },
        run_id=run_id,
    )

    payload: dict[str, Any] = {
        "status": "ok",
        "tool_version": tool_version,
        "file": file,
        "contract": contract,
        **extracted,
        "resource_uri": uri,
        "sha256": digest,
    }
    return _make_result(payload)


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
