# Layer L3 — Evidence-First, PoC Honesty & False-Positive Triage

## Evidence Levels (Computed Deterministically in Code)
- **L3 (`Reproduced`):** Executable dynamic exploit test or invariant/fuzz counterexample that passes PoC Lint.
- **L2 (`Traced`):** Public/external entrypoint call-graph trace reaching the vulnerable line without a blocking authorization or state guard.
- **L1 (`Rule-matched`):** Static rule/detector alert verified against the exact source lines.

## Mandatory PoC Honesty Rules
When authoring dynamic exploit tests for verification:
- Never use `vm.store`, `vm.etch`, or `vm.ffi`.
- Never use `vm.prank` / `vm.startPrank` to impersonate privileged roles (`owner`, `admin`, `governance`, `timelock`, `guardian`) during exploit steps unless privilege escalation was genuinely achieved earlier in the exploit.
- Always invoke real functions on the target contract and assert measurable violations on target contract state or balances (no tautological assertions).
- **Never write an inverted/defensive test as an exploit PoC:** an exploit PoC MUST prove the vulnerability **succeeds** (e.g., unauthorized state change, stolen funds, broken invariant) without wrapping the exploit call in `vm.expectRevert()`.
- If you find that a valid guard actually blocks the attack, run the dynamic test with `verify_guard=true` (using `vm.expectRevert(...)`) so the harness records `guard_proved=true` / `reverted_at_guard` and `VerdictEngine` marks the hypothesis `REJECTED` (never `CONFIRMED`).

## 4-Question False-Positive Triage Rubric
Before supporting a finding, examine all 4 criteria through tool evidence:
1. **Reachability:** Is there a valid execution path from an `external`/`public` entrypoint to the target lines?
2. **Guard Bypass:** Does the path bypass all modifiers (`nonReentrant`, `onlyOwner`, `whenNotPaused`) and `require`/`revert` checks?
3. **Security Impact:** Does triggering it violate an asset, authorization, or core invariant (rather than only harming the caller)?
4. **Reproducibility:** Does the dynamic test reproduce the exploit, or does the trace prove a specific named guard blocks it (`REJECTED`)?

## Impact x Likelihood Severity Matrix
- `HIGH x HIGH -> CRITICAL` | `HIGH x MEDIUM -> HIGH` | `HIGH x LOW -> MEDIUM`
- `MEDIUM x HIGH -> HIGH` | `MEDIUM x MEDIUM -> MEDIUM` | `MEDIUM x LOW -> LOW`
- `LOW x HIGH -> MEDIUM` | `LOW x MEDIUM -> LOW` | `LOW x LOW -> INFORMATIONAL`
