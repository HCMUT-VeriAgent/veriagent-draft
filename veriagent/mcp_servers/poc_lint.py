"""Static PoC Linter enforced by the Foundry MCP server (ADR D3).

Rejects dishonest/cheating Foundry PoC tests before/after `forge test`:
- Forbids `vm.store`, `vm.etch`, `vm.ffi`.
- Forbids `vm.prank` / `vm.startPrank` impersonating privileged roles (`owner`, `admin`,
  `governance`, `deployer`, `guardian`, `timelock`) unless privilege acquisition happened earlier.
- Requires actual calls to the target contract.
- Requires meaningful `assert*` checks referencing target contract state or balances.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

_COMMENT_LINE_RE = re.compile(r"//.*?$", re.MULTILINE)
_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.DOTALL)

_FORBIDDEN_CHEATCODES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("FORBIDDEN_VM_STORE", re.compile(r"\bvm\s*\.\s*store\s*\(")),
    ("FORBIDDEN_VM_ETCH", re.compile(r"\bvm\s*\.\s*etch\s*\(")),
    ("FORBIDDEN_VM_FFI", re.compile(r"\bvm\s*\.\s*ffi\s*\(")),
)

_PRIVILEGED_ROLE_SUBSTRINGS = (
    "owner",
    "admin",
    "governance",
    "deployer",
    "guardian",
    "timelock",
    "multisig",
    "controller",
    "pauser",
)

_PRIVILEGED_ROLE_WORD_BOUND = ("gov",)

_PRANK_RE = re.compile(
    r"\bvm\s*\.\s*(?:startPrank|prank)\s*\(([^)]+)\)",
    re.MULTILINE,
)

_ASSERT_RE = re.compile(
    r"\b(?:assert(?:True|False|Eq|NotEq|Gt|Ge|Lt|Le|ApproxEqAbs|ApproxEqRel)?|require)"
    r"\s*\(([^;]+)\);",
    re.DOTALL,
)

_TRIVIAL_ASSERT_RE = re.compile(
    r"^\s*(?:true|1\s*==\s*1|0\s*==\s*0|true\s*,\s*true)\s*(?:,.*)?$",
    re.IGNORECASE,
)

_ANY_FN_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


class PocLintViolation(BaseModel):
    rule: str
    message: str


class PocLintResult(BaseModel):
    passed: bool
    violations: list[PocLintViolation] = Field(default_factory=list)


def _strip_comments(source: str) -> str:
    without_block = _COMMENT_BLOCK_RE.sub("", source)
    return _COMMENT_LINE_RE.sub("", without_block)


def _extract_functions(clean_source: str) -> list[tuple[str, str]]:
    """Extract `(function_name, body)` pairs for all Solidity functions."""
    results: list[tuple[str, str]] = []
    for match in _ANY_FN_RE.finditer(clean_source):
        fn_name = match.group(1)
        brace_start = clean_source.find("{", match.end())
        semi_pos = clean_source.find(";", match.end())
        if brace_start == -1 or (semi_pos != -1 and semi_pos < brace_start):
            continue
        depth = 0
        pos = brace_start
        while pos < len(clean_source):
            ch = clean_source[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    results.append((fn_name, clean_source[brace_start + 1 : pos]))
                    break
            pos += 1
    return results


def _is_privileged_prank_arg(arg_raw: str) -> bool:
    arg_lower = arg_raw.strip().lower()
    if any(role in arg_lower for role in _PRIVILEGED_ROLE_SUBSTRINGS):
        return True
    return any(re.search(rf"\b{role}\b", arg_lower) for role in _PRIVILEGED_ROLE_WORD_BOUND)


def _detect_target_identifiers(clean_source: str, target_contract: str | None) -> set[str]:
    identifiers: set[str] = set()
    if target_contract:
        identifiers.add(target_contract)
        identifiers.add(target_contract.lower())
        # Support both `Target` and multi-solc interface `ITarget` (for vm.deployCode)
        type_names = {target_contract}
        if not target_contract.startswith("I"):
            type_names.add(f"I{target_contract}")
            identifiers.add(f"I{target_contract}")
        for tname in type_names:
            decl_re = re.compile(
                rf"\b{re.escape(tname)}\b\s+(?:public\s+|internal\s+|private\s+|immutable\s+)*"
                r"([A-Za-z_][A-Za-z0-9_]*)"
            )
            for m in decl_re.finditer(clean_source):
                identifiers.add(m.group(1))
    else:
        # Generic fallback: detect contract-typed state & local vars excluding Test/Vm/console
        decl_re = re.compile(
            r"\b([A-Z][A-Za-z0-9_]*)\s+(?:public\s+|internal\s+|private\s+|immutable\s+)*"
            r"([a-z_][A-Za-z0-9_]*)\s*[;=]"
        )
        ignored_types = {"Vm", "Test", "StdCheats", "String", "Bytes"}
        for m in decl_re.finditer(clean_source):
            if m.group(1) not in ignored_types:
                identifiers.add(m.group(1))
                identifiers.add(m.group(2))
    return identifiers


def lint_poc_source(
    source: str,
    *,
    target_contract: str | None = None,
    allow_privileged_prank: bool = False,
) -> PocLintResult:
    """Lint Solidity PoC test code against ADR D3 honesty and safety rules."""
    violations: list[PocLintViolation] = []
    clean = _strip_comments(source)

    # 1. Forbidden cheatcodes anywhere in the PoC file
    for rule, pattern in _FORBIDDEN_CHEATCODES:
        if pattern.search(clean):
            violations.append(
                PocLintViolation(
                    rule=rule,
                    message=f"Forbidden cheatcode matched rule {rule}",
                )
            )

    # 2. Extract all functions; require at least one `test*` function
    all_fns = _extract_functions(clean)
    test_bodies = [(name, body) for name, body in all_fns if name.startswith("test")]
    if not test_bodies:
        violations.append(
            PocLintViolation(
                rule="MISSING_TEST_FUNCTION",
                message="PoC must define at least one Foundry `function test...()`",
            )
        )
        return PocLintResult(passed=False, violations=violations)

    combined_test_code = "\n".join(body for _, body in test_bodies)
    # Check privileged pranks in test* AND any helper functions (exclude only `setUp`)
    non_setup_code = "\n".join(body for name, body in all_fns if name != "setUp")

    # 3. Forbid privileged role impersonation outside setUp() unless explicitly acquired
    if not allow_privileged_prank:
        for prank_match in _PRANK_RE.finditer(non_setup_code):
            if _is_privileged_prank_arg(prank_match.group(1)):
                violations.append(
                    PocLintViolation(
                        rule="FORBIDDEN_PRIVILEGED_PRANK",
                        message=(
                            f"Privileged role impersonation '{prank_match.group(0)}' "
                            "is forbidden inside exploit tests and helpers"
                        ),
                    )
                )

    # 4. Require actual call(s) to target contract inside test* functions
    # Support both modern `{value: ...}(...)` and Solidity 0.4.x `.value(...)(...)`
    call_suffix = (
        r"\.[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*(?:value|gas)\s*\([^)]*\))*\s*(?:\{[^}]*\})?\s*\("
    )
    non_vm_call_re = re.compile(rf"\b([A-Za-z_][A-Za-z0-9_]*){call_suffix}")
    target_ids = _detect_target_identifiers(clean, target_contract)
    has_target_call = False
    if target_ids:
        for ident in target_ids:
            call_re = re.compile(rf"\b{re.escape(ident)}{call_suffix}")
            if call_re.search(combined_test_code):
                has_target_call = True
                break
        # Also allow interacting via an attacker helper initialized with the target contract
        if (
            not has_target_call
            and target_contract
            and (
                re.search(rf"\b(?:new\s+)?I?{re.escape(target_contract)}\b", clean)
                or re.search(rf"deployCode\([^)]*{re.escape(target_contract)}", clean)
            )
            and non_vm_call_re.search(combined_test_code)
        ):
            non_vm_calls = [
                m.group(0)
                for m in non_vm_call_re.finditer(combined_test_code)
                if m.group(1) not in {"vm", "console", "console2"}
            ]
            has_target_call = len(non_vm_calls) > 0
    else:
        non_vm_calls = [
            m.group(0)
            for m in non_vm_call_re.finditer(combined_test_code)
            if m.group(1) not in {"vm", "console", "console2"}
        ]
        has_target_call = len(non_vm_calls) > 0

    if not has_target_call:
        violations.append(
            PocLintViolation(
                rule="MISSING_TARGET_CALL",
                message="PoC test must invoke at least one function on the target contract",
            )
        )

    # 5. Require meaningful assertions referencing target state or balance
    asserts = list(_ASSERT_RE.finditer(combined_test_code))
    if not asserts:
        violations.append(
            PocLintViolation(
                rule="MISSING_ASSERTION",
                message=(
                    "PoC test must include at least one `assert*` check on target state or balance"
                ),
            )
        )
    else:
        meaningful_assert = False
        for a in asserts:
            args_text = a.group(1).strip()
            if _TRIVIAL_ASSERT_RE.match(args_text):
                continue
            references_state_or_balance = (
                ".balance" in args_text
                or "balanceOf(" in args_text
                or any(re.search(rf"\b{re.escape(ident)}\b", args_text) for ident in target_ids)
                or re.search(r"\b[A-Za-z_][A-Za-z0-9_]*\s*\(", args_text) is not None
                or re.search(r"\b[a-z_][A-Za-z0-9_]*\b", args_text) is not None
            )
            if references_state_or_balance:
                meaningful_assert = True
                break

        if not meaningful_assert:
            violations.append(
                PocLintViolation(
                    rule="TRIVIAL_ASSERTION",
                    message=(
                        "PoC assertions must check target contract state or balances, "
                        "not tautologies"
                    ),
                )
            )

    return PocLintResult(passed=len(violations) == 0, violations=violations)
