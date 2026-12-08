"""Isolated stdio MCP server for workspace filesystem, code search, symbols, and PoC writing.

Implements ADR D1, D2, D7, D9:
- `list_project`: enumerate .sol files, Foundry config, and pragma versions.
- `read_file`: line-windowed reading (default <= 200 lines) with line numbers.
- `search_code`: ripgrep (`rg`) or pure-Python fallback search bounded to workspace roots.
- `find_symbol`: Solidity AST-style definition & reference lookup across workspace.
- `write_poc`: atomic writer strictly restricted to `<project_root>/test/veriagent_poc/`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.mcpserver import Context, MCPServer

from veriagent.mcp_servers.common import (
    file_uri_to_path,
    get_env_workspace_roots,
    resolve_within_roots,
    run_subprocess_isolated,
    veriagent_meta,
)
from veriagent.mcp_servers.poc_lint import format_lint_violations, lint_poc_source

DEFAULT_EXCLUDE_DIRS = frozenset(
    {".git", "node_modules", "lib", "out", "cache", "artifacts", ".veriagent", "__pycache__"}
)
DEFAULT_READ_WINDOW = 200
MAX_READ_WINDOW = 500
POC_SUBDIR = Path("test") / "veriagent_poc"

_SAFE_HYP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_DEF_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("contract", re.compile(r"^\s*(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ("interface", re.compile(r"^\s*interface\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ("library", re.compile(r"^\s*library\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ("function", re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")),
    ("modifier", re.compile(r"^\s*modifier\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ("event", re.compile(r"^\s*event\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")),
    ("error", re.compile(r"^\s*error\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")),
    ("struct", re.compile(r"^\s*struct\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    ("enum", re.compile(r"^\s*enum\s+([A-Za-z_][A-Za-z0-9_]*)\b")),
    (
        "state_variable",
        re.compile(
            r"^\s*(?:mapping\s*\([^;]+\)|[A-Za-z_][A-Za-z0-9_\[\]]*)\s+"
            r"(?:(?:public|private|internal|immutable|constant)\s+)*"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
        ),
    ),
)

server = MCPServer(name="fs", version="0.1.0", log_level="WARNING")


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


def _iter_workspace_files(
    base: Path,
    *,
    exclude_dirs: set[str],
    glob_pattern: str = "*.sol",
) -> list[Path]:
    if base.is_file():
        return [base]
    matched: list[Path] = []
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        root_path = Path(root)
        for fname in sorted(files):
            candidate = root_path / fname
            if candidate.match(glob_pattern):
                matched.append(candidate)
    return matched


def _rel_posix(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.name


def _python_search(
    files: list[Path],
    base: Path,
    *,
    query: str,
    regex: bool,
    max_matches: int,
) -> tuple[list[dict[str, Any]], bool]:
    pattern = re.compile(query) if regex else re.compile(re.escape(query))
    matches: list[dict[str, Any]] = []
    truncated = False

    for fpath in files:
        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            if pattern.search(line):
                matches.append(
                    {
                        "file": _rel_posix(fpath, base),
                        "line": idx,
                        "text": line.strip()[:300],
                    }
                )
                if len(matches) >= max_matches:
                    truncated = True
                    return matches, truncated

    return matches, truncated


@server.tool(
    name="list_project",
    description="List in-scope Solidity files, Foundry config files, and pragma versions.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["SCOPING", "RECON"],
        capability="structure",
        stage=1,
        timeout_s=30.0,
    ),
)
async def list_project(
    root_dir: str = ".",
    exclude_dirs: list[str] | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(root_dir, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved.exists():
        return _make_result(
            {"status": "not_applicable", "reason": f"Path '{root_dir}' does not exist"}
        )

    excluded = set(DEFAULT_EXCLUDE_DIRS)
    if exclude_dirs:
        excluded.update(exclude_dirs)

    sol_paths = _iter_workspace_files(resolved, exclude_dirs=excluded, glob_pattern="*.sol")
    base_dir = resolved if resolved.is_dir() else resolved.parent

    sol_files: list[str] = []
    pragmas: set[str] = set()
    for p in sol_paths:
        rel = _rel_posix(p, base_dir)
        if rel.startswith("test/veriagent_poc/"):
            continue
        sol_files.append(rel)
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in _PRAGMA_RE.finditer(text):
            pragmas.add(m.group(1).strip())

    config_files = [
        name
        for name in ("foundry.toml", "remappings.txt", "hardhat.config.js", "hardhat.config.ts")
        if (base_dir / name).is_file()
    ]

    return _make_result(
        {
            "status": "ok",
            "project_root": str(base_dir),
            "solidity_files": sol_files,
            "file_count": len(sol_files),
            "config_files": config_files,
            "pragmas": sorted(pragmas),
        }
    )


@server.tool(
    name="read_file",
    description=(
        "Read a line-windowed slice of a workspace file with line numbers (default <= 200)."
    ),
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["SCOPING", "RECON", "HYPOTHESIS", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=30.0,
    ),
)
async def read_file(
    file_path: str,
    start_line: int = 1,
    end_line: int | None = None,
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved = resolve_within_roots(file_path, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not resolved.is_file():
        return _make_result(
            {"status": "not_applicable", "reason": f"File '{file_path}' does not exist"}
        )

    if start_line < 1:
        return _make_result(
            {
                "status": "failed",
                "error_code": "INVALID_LINE_RANGE",
                "recoverable": True,
                "message": "start_line must be >= 1",
            },
            is_error=True,
        )

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    total_lines = len(lines)
    effective_end = (
        min(start_line + DEFAULT_READ_WINDOW - 1, total_lines)
        if end_line is None
        else min(end_line, start_line + MAX_READ_WINDOW - 1, total_lines)
    )
    if effective_end < start_line and total_lines > 0:
        return _make_result(
            {
                "status": "failed",
                "error_code": "INVALID_LINE_RANGE",
                "recoverable": True,
                "message": f"Invalid range {start_line}..{end_line} (total lines: {total_lines})",
            },
            is_error=True,
        )

    sliced = lines[start_line - 1 : effective_end]
    numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(sliced, start=start_line))
    return _make_result(
        {
            "status": "ok",
            "file": resolved.name,
            "start_line": start_line,
            "end_line": effective_end,
            "total_lines": total_lines,
            "truncated": effective_end < total_lines,
            "content": numbered,
        }
    )


@server.tool(
    name="search_code",
    description="Search Solidity/workspace files using ripgrep (or Python fallback) within roots.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "HYPOTHESIS", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=30.0,
    ),
)
async def search_code(
    query: str,
    target_path: str = ".",
    regex: bool = False,
    glob: str = "*.sol",
    max_matches: int = 50,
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
            {"status": "not_applicable", "reason": f"Path '{target_path}' does not exist"}
        )

    if not query.strip():
        return _make_result(
            {
                "status": "failed",
                "error_code": "EMPTY_QUERY",
                "recoverable": True,
                "message": "Search query must be non-empty",
            },
            is_error=True,
        )

    cap = max(1, min(max_matches, 200))
    base_dir = resolved if resolved.is_dir() else resolved.parent
    rg_bin = shutil.which("rg")

    if rg_bin:
        cmd = [rg_bin, "--json", "--glob", glob]
        if not regex:
            cmd.append("--fixed-strings")
        for ex in sorted(DEFAULT_EXCLUDE_DIRS):
            cmd.extend(["--glob", f"!{ex}/**"])
        cmd.extend([query, str(resolved)])
        rc, stdout, stderr, timed_out = await run_subprocess_isolated(
            cmd,
            cwd=base_dir,
            timeout_s=25.0,
        )
        if timed_out:
            return _make_result(
                {"status": "failed", "error_code": "SEARCH_TIMEOUT", "message": stderr},
                is_error=True,
            )
        if rc in {0, 1}:
            matches: list[dict[str, Any]] = []
            truncated = False
            for raw_line in stdout.splitlines():
                try:
                    ev = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") != "match":
                    continue
                data = ev.get("data", {})
                f_raw = (data.get("path") or {}).get("text", "")
                line_no = data.get("line_number")
                line_txt = ((data.get("lines") or {}).get("text") or "").strip()
                f_rel = _rel_posix(Path(f_raw).resolve(), base_dir) if f_raw else ""
                matches.append({"file": f_rel, "line": line_no, "text": line_txt[:300]})
                if len(matches) >= cap:
                    truncated = True
                    break
            return _make_result(
                {
                    "status": "ok",
                    "engine": "ripgrep",
                    "query": query,
                    "match_count": len(matches),
                    "truncated": truncated,
                    "matches": matches,
                }
            )

    try:
        files = _iter_workspace_files(
            resolved,
            exclude_dirs=set(DEFAULT_EXCLUDE_DIRS),
            glob_pattern=glob,
        )
        matches, truncated = _python_search(
            files,
            base_dir,
            query=query,
            regex=regex,
            max_matches=cap,
        )
    except re.error as exc:
        return _make_result(
            {
                "status": "failed",
                "error_code": "INVALID_REGEX",
                "recoverable": True,
                "message": str(exc),
            },
            is_error=True,
        )

    return _make_result(
        {
            "status": "ok",
            "engine": "python",
            "query": query,
            "match_count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }
    )


@server.tool(
    name="find_symbol",
    description="Locate Solidity symbol definitions and references across workspace .sol files.",
    annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
    meta=veriagent_meta(
        phases=["RECON", "HYPOTHESIS", "VERIFY"],
        capability="structure",
        stage=1,
        timeout_s=30.0,
    ),
)
async def find_symbol(
    symbol: str,
    target_path: str = ".",
    include_references: bool = True,
    max_references: int = 50,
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
            {"status": "not_applicable", "reason": f"Path '{target_path}' does not exist"}
        )

    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", symbol):
        return _make_result(
            {
                "status": "failed",
                "error_code": "INVALID_SYMBOL",
                "recoverable": True,
                "message": f"Invalid Solidity identifier: '{symbol}'",
            },
            is_error=True,
        )

    base_dir = resolved if resolved.is_dir() else resolved.parent
    sol_files = _iter_workspace_files(
        resolved,
        exclude_dirs=set(DEFAULT_EXCLUDE_DIRS),
        glob_pattern="*.sol",
    )
    if not sol_files:
        return _make_result(
            {"status": "not_applicable", "reason": f"No .sol files found under '{target_path}'"}
        )

    ref_re = re.compile(rf"\b{re.escape(symbol)}\b")
    definitions: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    def_coords: set[tuple[str, int]] = set()
    ref_cap = max(1, min(max_references, 200))

    for fpath in sol_files:
        rel = _rel_posix(fpath, base_dir)
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, line in enumerate(lines, start=1):
            matched_def = False
            for kind, pat in _DEF_PATTERNS:
                m = pat.match(line)
                if m and m.group(1) == symbol:
                    definitions.append(
                        {
                            "kind": kind,
                            "name": symbol,
                            "file": rel,
                            "line": idx,
                            "text": line.strip(),
                        }
                    )
                    def_coords.add((rel, idx))
                    matched_def = True
                    break
            if (
                include_references
                and not matched_def
                and len(references) < ref_cap
                and ref_re.search(line)
                and (rel, idx) not in def_coords
            ):
                references.append({"file": rel, "line": idx, "text": line.strip()[:300]})

    return _make_result(
        {
            "status": "ok",
            "symbol": symbol,
            "definition_count": len(definitions),
            "definitions": definitions,
            "reference_count": len(references),
            "references": references,
        }
    )


@server.tool(
    name="write_poc",
    description=(
        "Atomically write an isolated Foundry PoC test into `test/veriagent_poc/PoC_<id>.t.sol`."
    ),
    annotations=types.ToolAnnotations(read_only_hint=False, destructive_hint=False),
    meta=veriagent_meta(
        phases=["VERIFY"],
        capability="dynamic",
        stage=3,
        timeout_s=30.0,
    ),
)
async def write_poc(
    hypothesis_id: str,
    test_contract_code: str,
    project_root: str = ".",
    ctx: Context[Any, Any] | None = None,
) -> types.CallToolResult:
    roots = await _get_roots(ctx)
    try:
        resolved_root = resolve_within_roots(project_root, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    if not _SAFE_HYP_ID_RE.match(hypothesis_id):
        return _make_result(
            {
                "status": "failed",
                "error_code": "SANDBOX_VIOLATION",
                "recoverable": True,
                "message": (
                    f"Unsafe hypothesis_id '{hypothesis_id}'; only [A-Za-z0-9_-] allowed "
                    "to prevent writing outside test/veriagent_poc/"
                ),
            },
            is_error=True,
        )

    if not test_contract_code.strip():
        return _make_result(
            {
                "status": "failed",
                "error_code": "EMPTY_POC_CODE",
                "recoverable": True,
                "message": "test_contract_code must be non-empty",
            },
            is_error=True,
        )

    poc_dir = (resolved_root / POC_SUBDIR).resolve()
    try:
        resolve_within_roots(poc_dir, roots)
    except PermissionError as exc:
        return _make_result(
            {"status": "failed", "error_code": "SANDBOX_VIOLATION", "message": str(exc)},
            is_error=True,
        )

    poc_dir.mkdir(parents=True, exist_ok=True)
    target_file = (poc_dir / f"PoC_{hypothesis_id}.t.sol").resolve()
    try:
        target_file.relative_to(poc_dir)
    except ValueError:
        return _make_result(
            {
                "status": "failed",
                "error_code": "SANDBOX_VIOLATION",
                "message": "Resolved PoC path escaped test/veriagent_poc/",
            },
            is_error=True,
        )

    encoded = test_contract_code.encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()

    # Atomic write: temp file in same directory + os.replace
    fd, tmp_name = tempfile.mkstemp(prefix=".poc_", suffix=".tmp", dir=str(poc_dir))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
        os.replace(tmp_name, target_file)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    rel_path = target_file.relative_to(resolved_root).as_posix()
    lint_res = lint_poc_source(test_contract_code)
    payload: dict[str, Any] = {
        "status": "ok",
        "hypothesis_id": hypothesis_id,
        "poc_path": str(target_file),
        "relative_path": rel_path,
        "bytes_written": len(encoded),
        "sha256": digest,
        "poc_lint_passed": lint_res.passed,
        "is_defensive_test": lint_res.is_defensive_test,
    }
    if not lint_res.passed:
        payload["lint_violations"] = [v.model_dump() for v in lint_res.violations]
        payload["lint_feedback"] = format_lint_violations(lint_res.violations)
    return _make_result(payload)


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
