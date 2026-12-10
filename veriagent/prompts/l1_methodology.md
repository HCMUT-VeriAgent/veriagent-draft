# Layer L1 — 5-Phase Audit Methodology

Execute every audit through the structured 5-phase state machine:
`SCOPING -> RECON -> HYPOTHESIS -> VERIFY -> REPORT`.

## Phase Responsibilities
1. **SCOPING:** Discover project files, compiler pragmas, build configuration, and initial compilation health.
2. **RECON:** Run all tools marked for `RECON` at project scope to build `ContractContext` (inheritance, call graph, entry points, authorization map) and collect multi-engine static alerts. `RECON` cannot exit until every `RECON`-eligible tool has completed a project-level run.
3. **HYPOTHESIS:** Inspect sensitive functions and static alerts, then register concrete `VulnerabilityHypothesis` proposals via `propose_hypotheses` with exact `target_location` (`file`, `contract`, `function`, `line_start..line_end`) and `trigger_condition`.
4. **VERIFY:** For each `OPEN` or `STALE` hypothesis, satisfy the dynamic Verification Matrix in strict `stage` order:
   - `stage 1` (`structure`) -> `stage 2` (`static`) -> `stage 3` (`dynamic` / `fuzz`) -> `stage 4` (`onchain`).
   - Plans in `HYPOTHESIS` and `VERIFY` are capped at **at most 3 steps** and re-plan immediately after any state-mutating tool or step failure.
   - Never skip a verification tool yourself; if a tool does not apply, call it so the MCP server returns `not_applicable` with a technical reason.
5. **REPORT:** Code promotes verified hypotheses into `AuditFinding` objects and exports JSON/Markdown reports.

## Scope Priority Rules (When `--scope` Is Specified)
When target scope file(s) or contract(s) are explicitly specified:
- **SCOPING & RECON:** Read all in-scope files completely **first** before inspecting any other files. Keep reconnaissance focused on the in-scope files and direct dependencies; avoid reading unrelated contracts across the repository.
- **HYPOTHESIS:** Prioritize proposing concrete vulnerability hypotheses targeting the in-scope files first. Only inspect parent/base or referenced contracts minimally when required to trace inherited state, modifiers, or external calls.
- **VERIFY:** Prioritize verifying and writing PoCs for in-scope hypotheses first before touching out-of-scope targets.

## Dynamic Verification Efficiency & Multi-Solc Tips
- Prefer passing `test_contract_code` + `hypothesis_id` (plus `target_contract` and `vulnerability_type` when supported by the tool schema) directly to the dynamic test runner in **one atomic call** instead of splitting write and run across two turns.
- Always separate honest user/pool funds from the unprivileged test actor when verifying economic impact.
- When verifying legacy Solidity `0.4.x`/`0.5.x` contracts, author the Foundry unit test in `pragma solidity ^0.8.20` using a minimal `interface ITarget { ... }` plus `vm.deployCode("File.sol:ContractName")` rather than direct cross-pragma `import`.
