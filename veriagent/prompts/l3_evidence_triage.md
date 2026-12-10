# Layer L3 — Evidence-First Verification, Honesty & False-Positive Triage

## Evidence Levels (Computed Deterministically in Code)
- **L3 (`Reproduced`):** Executable offline Foundry reproduction test or invariant/fuzz counterexample that passes PoC Lint.
- **L2 (`Traced`):** Public/external entrypoint call-graph trace reaching the vulnerable line without a blocking authorization or state guard.
- **L1 (`Rule-matched`):** Static rule/detector alert verified against the exact source lines.

## Mandatory PoC Honesty Rules
When authoring dynamic verification unit tests (`.t.sol`):
- Never use `vm.store`, `vm.etch`, or `vm.ffi`.
- Never use `vm.prank` / `vm.startPrank` to impersonate privileged roles (`owner`, `admin`, `governance`, `timelock`, `guardian`) during verification steps unless privilege escalation was genuinely achieved earlier in the test.
- Always invoke real functions on the target contract and assert measurable violations on target contract state or balances (never tautological or constant assertions).
- **Never write an inverted/defensive test as a vulnerability reproduction:** a reproduction test MUST prove the vulnerability condition **succeeds** (e.g., unauthorized state mutation, net excess balance outflow, broken invariant) without wrapping the trigger call in `vm.expectRevert()`.
- If a valid guard actually blocks the trigger, run the test with `verify_guard=true` (using `vm.expectRevert(...)`) so the harness records `guard_proved=true` / `reverted_at_guard` and `VerdictEngine` marks the hypothesis `REJECTED` (never `CONFIRMED`).

## Vulnerability-Class Impact Assertion Rubric
Every L3 reproduction test MUST prove concrete **security impact**, not merely a benign mechanism:
1. **Value Extraction (`REENTRANCY`, `FLASH_LOAN`, `ORACLE_MANIPULATION`, `PRECISION_LOSS`, `ARITHMETIC`):**
   - Seed independent `victim`/pool liquidity separate from the unprivileged actor (never mix `address(this)` funds with actor deposits).
   - Assert **positive net economic gain** (`actorBalanceAfter > actorBalanceBefore + actorTotalDeposited`) or protocol insolvency (`protocolBalance < honestUserClaims`). Never submit a self-withdrawal test that only withdraws the actor's own deposit (e.g., depositing 3 ETH and reentering to withdraw 3 ETH proves zero net extraction and masks Solidity `>=0.8.0` checked-underflow protection).
   - For `REENTRANCY`: trigger genuine re-entry inside a callback (`receive`, `fallback`, token/flash-loan hook) that re-invokes the target before state settles.
2. **Authorization & Upgrade (`ACCESS_CONTROL`, `SIGNATURE_REPLAY`, `PROXY_STORAGE_COLLISION`):**
   - Use an unprivileged caller (`assertNotEq(caller, owner)` before the call) and assert unauthorized privileged state change or fund outflow.
   - For `SIGNATURE_REPLAY`: execute a valid signed call once, then replay the same (or malleable/cross-domain) signature a **second time** and assert an additional state/balance change.
3. **Silent Failure & Accounting Desync (`UNCHECKED_LOW_LEVEL_CALL`, `LOGIC_ERROR`, `SHORT_ADDRESS`):**
   - Assert measurable divergence between internal accounting state and actual balances/assets (e.g., internal `credit` decremented while contract ETH balance remains unchanged after a failed low-level call).
4. **Denial of Service (`DENIAL_OF_SERVICE`):**
   - Use a 2-actor flow: (1) unprivileged actor triggers a low-cost state condition on the target, then (2) `vm.prank(honestUser)` invokes normal functionality and reverts via `vm.expectRevert()`.
   - Name the test function `test_dos_...` (containing `dos`, `grief`, `brick`, `freeze`, `lock`, or `stuck`) so PoC Lint distinguishes honest-user disruption from a defensive guard test.
5. **Ordering, Time & Randomness (`FRONT_RUNNING`, `TIME_MANIPULATION`, `BAD_RANDOMNESS`):**
   - `FRONT_RUNNING`: simulate mempool sequence (`actor front-run` -> `honest user tx` -> `actor back-run`) and assert actor profit or honest-user slippage loss.
   - `TIME_MANIPULATION`: keep validator timestamp drift realistic (`<= 60` seconds); never `vm.warp` days/years past a legitimate timelock.
   - `BAD_RANDOMNESS`: predict the outcome on-chain in the same block inside a helper contract and succeed across `>= 3` consecutive rounds.

## 4-Question False-Positive Triage Rubric
Before supporting a finding, examine all 4 criteria through tool evidence:
1. **Reachability:** Is there a valid execution path from an `external`/`public` entrypoint to the target lines?
2. **Guard Bypass:** Does the path bypass all modifiers (`nonReentrant`, `onlyOwner`, `whenNotPaused`), Solidity `>=0.8.0` arithmetic checks, and `require`/`revert` checks?
3. **Security Impact:** Does triggering it violate an asset, authorization, or core invariant (rather than only harming or breaking even for the caller)?
4. **Reproducibility:** Does the dynamic test reproduce the security impact, or does the trace prove a specific named guard blocks it (`REJECTED`)?

## Impact x Likelihood Severity Matrix
- `HIGH x HIGH -> CRITICAL` | `HIGH x MEDIUM -> HIGH` | `HIGH x LOW -> MEDIUM`
- `MEDIUM x HIGH -> HIGH` | `MEDIUM x MEDIUM -> MEDIUM` | `MEDIUM x LOW -> LOW`
- `LOW x HIGH -> MEDIUM` | `LOW x MEDIUM -> LOW` | `LOW x LOW -> INFORMATIONAL`
