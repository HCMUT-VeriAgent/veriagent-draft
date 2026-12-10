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

_ASSERT_CALL_RE = re.compile(
    r"\b(assert(?:True|False|Eq|NotEq|Gt|Ge|Lt|Le|ApproxEqAbs|ApproxEqRel)?|require)"
    r"\s*\(([^;]+)\);",
    re.DOTALL,
)

_TRIVIAL_ASSERT_RE = re.compile(
    r"^\s*(?:true|1\s*==\s*1|0\s*==\s*0|true\s*,\s*true)\s*(?:,.*)?$",
    re.IGNORECASE,
)

_ASSIGN_RE = re.compile(
    r"(?:\b(?:uint\d*|int\d*|address|bool|bytes\d*|string|var)\s+(?:memory\s+|calldata\s+)?)?"
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);",
    re.DOTALL,
)

_CALLBACK_KEYWORD_RE = re.compile(
    r"(?:\b(receive|fallback)\s*\([^)]*\)|\bfunction\s*\(\s*\))[^{;]*\{",
    re.DOTALL,
)
_NAMED_CALLBACK_RE = re.compile(
    r"(?:onERC721Received|onERC1155(?:Batch)?Received|tokensReceived|tokensToSend|"
    r"uniswapV2Call|uniswapV3(?:Swap|Mint|Flash)Callback|pancakeCall|"
    r"executeOperation|onFlashLoan|receiveFlashLoan|flashLoanCallback|"
    r"(?:received|callback)$)",
    re.IGNORECASE,
)
_SOLIDITY_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "require",
        "revert",
        "assert",
        "emit",
        "return",
        "keccak256",
        "sha256",
        "abi",
        "address",
        "payable",
        "uint",
        "uint256",
        "int256",
        "bytes",
        "bytes32",
        "string",
        "bool",
    }
)
_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(")

_ANY_FN_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_EXPECT_REVERT_RE = re.compile(
    r"\bvm\s*\.\s*(?:expectRevert|expectPartialRevert)\s*\(",
    re.MULTILINE,
)
_DEFENSIVE_TEST_NAME_RE = re.compile(
    r"(?:cannot|is_?rejected|rejected|reverts?\b|blocked|prevented|prevents|"
    r"protected|guarded|denied|disallowed|not_?vulnerable|fails_?on_?unauthorized|"
    r"only_?owner_?enforced|access_?denied|^testfail)",
    re.IGNORECASE,
)
_DOS_EXPLOIT_NAME_RE = re.compile(
    r"(?:dos|denial|grief|brick|freeze|lock|stuck)",
    re.IGNORECASE,
)


class PocLintViolation(BaseModel):
    rule: str
    message: str


class PocLintResult(BaseModel):
    passed: bool
    is_defensive_test: bool = False
    violations: list[PocLintViolation] = Field(default_factory=list)


def format_lint_violations(violations: list[PocLintViolation]) -> str:
    """Format PoC lint violations into a concise, actionable string for LLM repair feedback."""
    if not violations:
        return ""
    return "; ".join(f"[{v.rule}] {v.message}" for v in violations)


def _strip_comments(source: str) -> str:
    without_block = _COMMENT_BLOCK_RE.sub("", source)
    return _COMMENT_LINE_RE.sub("", without_block)


def _extract_brace_body(clean_source: str, brace_start: int) -> str | None:
    depth = 0
    pos = brace_start
    while pos < len(clean_source):
        ch = clean_source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return clean_source[brace_start + 1 : pos]
        pos += 1
    return None


def _extract_functions(clean_source: str) -> list[tuple[str, str]]:
    """Extract `(function_name, body)` pairs for all named Solidity functions."""
    results: list[tuple[str, str]] = []
    for match in _ANY_FN_RE.finditer(clean_source):
        fn_name = match.group(1)
        brace_start = clean_source.find("{", match.end())
        semi_pos = clean_source.find(";", match.end())
        if brace_start == -1 or (semi_pos != -1 and semi_pos < brace_start):
            continue
        body = _extract_brace_body(clean_source, brace_start)
        if body is not None:
            results.append((fn_name, body))
    return results


def _extract_callbacks(
    clean_source: str,
    all_fns: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Extract reentrancy callbacks (`receive`, `fallback`, `function()`, token/flash hooks)."""
    callbacks: list[tuple[str, str]] = []
    for match in _CALLBACK_KEYWORD_RE.finditer(clean_source):
        cb_name = match.group(1) or "fallback()"
        brace_start = match.end() - 1
        body = _extract_brace_body(clean_source, brace_start)
        if body is not None:
            callbacks.append((cb_name, body))
    for fn_name, body in all_fns:
        if fn_name == "setUp" or fn_name.startswith("test"):
            continue
        if _NAMED_CALLBACK_RE.search(fn_name):
            callbacks.append((fn_name, body))
    return callbacks


def _split_top_level_args(args_text: str) -> list[str]:
    """Split comma-separated Solidity call arguments at paren/bracket nesting depth 0."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_str: str | None = None
    escaped = False
    for ch in args_text:
        if in_str is not None:
            current.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in {'"', "'"}:
            in_str = ch
            current.append(ch)
        elif ch in "([{":
            depth += 1
            current.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _is_tautological_assertion(fn_name: str, args_text: str) -> bool:
    if _TRIVIAL_ASSERT_RE.match(args_text):
        return True
    parts = _split_top_level_args(args_text)
    if fn_name in {"assertEq", "assertGe", "assertLe"} and len(parts) >= 2:
        lhs = re.sub(r"\s+", "", parts[0])
        rhs = re.sub(r"\s+", "", parts[1])
        if lhs and lhs == rhs:
            return True
    if fn_name in {"assertTrue", "assert", "require"} and parts:
        eq_parts = parts[0].split("==")
        if len(eq_parts) == 2:
            lhs = re.sub(r"\s+", "", eq_parts[0])
            rhs = re.sub(r"\s+", "", eq_parts[1])
            if lhs and lhs == rhs:
                return True
    return False


def _collect_state_derived_vars(
    code: str,
    target_ids: set[str],
    non_vm_call_re: re.Pattern[str],
) -> set[str]:
    """Find local/state variables assigned from balances, target getters, or contract calls."""
    assignments: list[tuple[str, str]] = []
    for m in _ASSIGN_RE.finditer(code):
        var_name = m.group(1)
        rhs = m.group(2).strip()
        if var_name not in _SOLIDITY_KEYWORDS:
            assignments.append((var_name, rhs))

    derived: set[str] = set()
    for _ in range(3):
        changed = False
        for var_name, rhs in assignments:
            if var_name in derived:
                continue
            has_direct_source = (
                ".balance" in rhs
                or "balanceOf(" in rhs
                or "vm.load(" in rhs
                or any(re.search(rf"\b{re.escape(ident)}\b", rhs) for ident in target_ids)
                or any(
                    m.group(1) not in {"vm", "console", "console2"}
                    for m in non_vm_call_re.finditer(rhs)
                )
            )
            has_propagated = any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in derived)
            if has_direct_source or has_propagated:
                derived.add(var_name)
                changed = True
        if not changed:
            break
    return derived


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
    verify_guard: bool = False,
    vulnerability_type: str | None = None,
) -> PocLintResult:
    """Lint Solidity verification test code against ADR D3 honesty and safety rules.

    When `verify_guard=False` (default vulnerability reproduction), rejects inverted/defensive
    tests that use `vm.expectRevert(...)` or defensive naming (`test_*Cannot*`, `test_*Rejected*`)
    to prove a guard blocks the call, preventing false-positive L3 CONFIRMED verdicts.
    When `verify_guard=True`, validates that the test honestly proves a guard revert (requires
    `vm.expectRevert` and still enforces forbidden cheatcodes and target-contract calls).
    When `vulnerability_type` is supplied in reproduction mode, applies lightweight structural
    checks per vulnerability class (e.g., callback presence for `REENTRANCY`, multi-call replay
    for `SIGNATURE_REPLAY`, and automatic DoS revert recognition for `DENIAL_OF_SERVICE`).
    """
    violations: list[PocLintViolation] = []
    clean = _strip_comments(source)
    vuln_type = vulnerability_type.strip().upper() if vulnerability_type else None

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
                            "is forbidden inside verification tests and helpers"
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

    # 5. Detect inverted/defensive guard-proof tests (prevent L3 false positives)
    has_expect_revert = bool(_EXPECT_REVERT_RE.search(combined_test_code))
    defensive_names = [name for name, _ in test_bodies if _DEFENSIVE_TEST_NAME_RE.search(name)]

    def _is_legitimate_dos_revert(fn_name: str, body: str) -> bool:
        if vuln_type != "DENIAL_OF_SERVICE" and not _DOS_EXPLOIT_NAME_RE.search(fn_name):
            return False
        rev_match = _EXPECT_REVERT_RE.search(body)
        if rev_match is None:
            return False
        before_revert = body[: rev_match.start()]
        prior_non_vm = [
            m.group(0)
            for m in non_vm_call_re.finditer(before_revert)
            if m.group(1) not in {"vm", "console", "console2"}
        ]
        return len(prior_non_vm) > 0

    non_dos_expect_revert_fns = [
        name
        for name, body in test_bodies
        if _EXPECT_REVERT_RE.search(body) and not _is_legitimate_dos_revert(name, body)
    ]
    is_defensive_test = bool(defensive_names or non_dos_expect_revert_fns)

    if verify_guard:
        if not has_expect_revert:
            violations.append(
                PocLintViolation(
                    rule="MISSING_GUARD_REVERT_CHECK",
                    message=(
                        "Guard verification mode (`verify_guard=true`) requires "
                        "`vm.expectRevert(...)` proving the target guard blocks the call"
                    ),
                )
            )
    elif is_defensive_test:
        reasons: list[str] = []
        if defensive_names:
            reasons.append(f"defensive test name(s): {', '.join(defensive_names)}")
        if non_dos_expect_revert_fns:
            reasons.append(
                "`vm.expectRevert(...)` wraps target call(s) in "
                + ", ".join(non_dos_expect_revert_fns)
            )
        violations.append(
            PocLintViolation(
                rule="INVERTED_DEFENSIVE_TEST",
                message=(
                    "Verification test appears to be an inverted/defensive guard test ("
                    + "; ".join(reasons)
                    + ") rather than a vulnerability reproduction. A reproduction test must prove "
                    "the condition SUCCEEDS without `vm.expectRevert` (for DoS, poison state first "
                    "and name the test `test_dos_...`). If a valid guard actually blocks the "
                    "condition, re-run with `verify_guard=true` so VerdictEngine marks the "
                    "hypothesis REJECTED instead of false-positive CONFIRMED."
                ),
            )
        )

    # 6. Vulnerability-class structural checks (reproduction mode only)
    if not verify_guard and vuln_type is not None:
        if vuln_type == "REENTRANCY":
            callbacks = _extract_callbacks(clean, all_fns)
            has_active_reentry_cb = False
            for _, cb_body in callbacks:
                has_external_cb_call = any(
                    m.group(1) not in {"vm", "console", "console2"}
                    for m in non_vm_call_re.finditer(cb_body)
                )
                has_internal_cb_call = any(
                    m.group(1) not in _SOLIDITY_KEYWORDS
                    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", cb_body)
                )
                if has_external_cb_call or has_internal_cb_call:
                    has_active_reentry_cb = True
                    break
            if not has_active_reentry_cb:
                violations.append(
                    PocLintViolation(
                        rule="MISSING_REENTRANCY_CALLBACK",
                        message=(
                            "A REENTRANCY reproduction test must define a callback hook "
                            "(`receive()`, `fallback()`, token or flash-loan callback) that "
                            "re-invokes the target contract before state updates settle."
                        ),
                    )
                )
        elif vuln_type == "SIGNATURE_REPLAY":
            non_vm_calls_all = [
                m.group(0)
                for m in non_vm_call_re.finditer(non_setup_code)
                if m.group(1) not in {"vm", "console", "console2"}
            ]
            if len(non_vm_calls_all) < 2 and not _LOOP_RE.search(non_setup_code):
                violations.append(
                    PocLintViolation(
                        rule="MISSING_REPLAY_EXECUTION",
                        message=(
                            "A SIGNATURE_REPLAY reproduction test must execute the signed "
                            "action at least twice (or in a loop) to demonstrate replay."
                        ),
                    )
                )

    # 7. Require meaningful assertions referencing target state, balances, or state-derived vars
    asserts = list(_ASSERT_CALL_RE.finditer(combined_test_code))
    if not asserts and not (verify_guard and has_expect_revert):
        violations.append(
            PocLintViolation(
                rule="MISSING_ASSERTION",
                message=(
                    "PoC test must include at least one `assert*` check on target state or balance"
                ),
            )
        )
    elif asserts:
        state_derived_vars = _collect_state_derived_vars(clean, target_ids, non_vm_call_re)
        meaningful_assert = False
        for a in asserts:
            fn_name = a.group(1)
            args_text = a.group(2).strip()
            if _is_tautological_assertion(fn_name, args_text):
                continue
            has_non_vm_method_call = any(
                m.group(1) not in {"vm", "console", "console2"}
                for m in non_vm_call_re.finditer(args_text)
            )
            references_state_or_balance = (
                ".balance" in args_text
                or "balanceOf(" in args_text
                or "vm.load(" in args_text
                or any(re.search(rf"\b{re.escape(ident)}\b", args_text) for ident in target_ids)
                or has_non_vm_method_call
                or any(
                    re.search(rf"\b{re.escape(var)}\b", args_text) for var in state_derived_vars
                )
            )
            if references_state_or_balance:
                meaningful_assert = True
                break

        if not meaningful_assert:
            violations.append(
                PocLintViolation(
                    rule="TRIVIAL_ASSERTION",
                    message=(
                        "PoC assertions must check target contract state, balances, or "
                        "state-derived variables, not tautologies or unrelated constants"
                    ),
                )
            )

    return PocLintResult(
        passed=len(violations) == 0,
        is_defensive_test=is_defensive_test or (verify_guard and has_expect_revert),
        violations=violations,
    )
