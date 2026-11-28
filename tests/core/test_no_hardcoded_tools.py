"""AST/source checks ensuring zero hard-coded tools or subprocess in veriagent/core/."""

import ast
import re
from pathlib import Path

CORE_DIR = Path(__file__).resolve().parents[2] / "veriagent" / "core"

FORBIDDEN_TOOL_OR_SERVER_LITERALS = (
    "slither",
    "foundry",
    "w3goaudit",
    "echidna",
    "forge",
    "anvil",
    "run_test",
    "run_detectors",
    "run_fuzz_invariant",
    "write_poc",
    "get_ast",
    "get_call_graph",
    "get_inheritance_graph",
    "query_findings",
    "anvil_fork_call",
    "run_echidna",
    "compile_project",
    "get_storage_layout",
)

_FORBIDDEN_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(name) for name in FORBIDDEN_TOOL_OR_SERVER_LITERALS) + r")\b",
    re.IGNORECASE,
)


def test_core_has_no_hardcoded_tool_names_or_subprocess() -> None:
    py_files = sorted(CORE_DIR.rglob("*.py"))
    assert len(py_files) >= 5

    violations: list[str] = []
    for py_file in py_files:
        text = py_file.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(py_file))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "subprocess" or alias.name.startswith("subprocess."):
                        violations.append(f"{py_file.name}:{node.lineno} imports subprocess")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == "subprocess" or node.module.startswith("subprocess."))
            ):
                violations.append(f"{py_file.name}:{node.lineno} imports from subprocess")

        for line_no, line in enumerate(text.splitlines(), start=1):
            match = _FORBIDDEN_RE.search(line)
            if match:
                violations.append(
                    f"{py_file.name}:{line_no} references hard-coded identifier '{match.group(0)}'"
                )

    assert violations == [], "Open-Closed violation in veriagent/core/:\n" + "\n".join(violations)
