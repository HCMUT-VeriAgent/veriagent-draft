# AGENTS.md — VeriAgent Coding & Architecture Rules

## Source of Truth & Precedence

- Authoritative architecture contract: `docs/ADR-v2-accepted.md` (**Status: ACCEPTED**, D1–D14).
- Project requirements: `topic.md`.
- Design report & diagrams: `Report/Contents/Chapter3/` and `diagram/`.
- **Conflict rule:** If `Report/Contents/Chapter3/` or `diagram/` conflicts with `docs/ADR-v2-accepted.md` (for example in-process adapters, hard-coded phase tool lists, or `IAuditReport` direction), **always follow `docs/ADR-v2-accepted.md`**.

## Repository Map

Existing paths in this checkout:
- `pyproject.toml` — Package metadata, dependencies (`mcp`, `pydantic`, `pytest`, `ruff`), and tool config.
- `mcp_servers.json` — Stdio MCP server registry config (`fs`, `slither`, `w3goaudit`, `ocr`, `foundry`, `onchain`, `echidna`).
- `.gitignore` — Excludes `.veriagent/workspaces/`, `.env`, `*.sqlite`, `__pycache__/`, `.venv/`.
- `veriagent/` — Python package:
  - `veriagent/schemas/` — Implemented Pydantic models (`ids`, `taxonomy`, `entities`, `budget`, `planning`, `execution`).
  - `veriagent/core/` — Implemented `interfaces.py` (D10), `mcp_hub.py` (`McpClientHub`, D1–D2), `coverage_gate.py` (D2), `verdict_engine.py` (D3), `orchestrator.py` (D7/D13), `context_manager.py` (L0–L5 + token budget, D5–D7), `planner.py` (D4–D5), and `agent_loop.py` (D4).
  - `veriagent/llm/` — Implemented `client.py` (`LLMClient` native tool-calling, retries, `TraceLogger`, D5/D13).
  - `veriagent/cli/` — Implemented `policies.py` (`AutonomousPolicy`, `ReplApprovalPolicy`), `mode_controller.py` (REPL `/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`), and `main.py` (D10/D12).
  - `veriagent/prompts/` — Implemented static prompt layers `l0_role_rules.md`..`l3_evidence_triage.md` (D5).
  - `veriagent/mcp_servers/` — Implemented `common.py`, `poc_lint.py` (D3), `fs_server.py`, `slither_server.py`, `foundry_server.py`.
  - `veriagent/memory/` — Implemented `project_store.py` (SQLite 7-table incremental store, D6/D7/D11) and `trace_logger.py` (`trace.jsonl`, D13).
  - `veriagent/report/` — Implemented `ReportGenerator` (`IAuditReport`, Markdown + JSON + `trace.jsonl` telemetry, D3/D8/D10).
  - `veriagent/eval/` — Implemented `datasets/` (SmartBugs, DVD, public audits), `matcher.py`, `baselines/` (`chat_only`, `manual_tools`), and `metrics.py` (`N >= 3`, `mean ± std`, ablation flags, D8).
  - Planned per `docs/ADR-v2-accepted.md`: remaining `app/` UI/API layer (optional future).
- `tests/` — Pytest suite (`tests/schemas/`, `tests/core/`, `tests/llm/`, `tests/cli/`, `tests/mcp_servers/`, `tests/memory/`, `tests/report/`, `tests/eval/`, `tests/integration/`, `tests/test_smoke.py`).
- `docs/ADR-v2-accepted.md` — Accepted architecture decisions (D1–D14) and 6-step implementation order.
- `docs/plan.md` — Phased implementation checklist.
- `topic.md` — Thesis requirements, deliverables, and benchmark scope.
- `Report/Contents/Chapter3/` — Architecture chapters (LaTeX).
- `diagram/` — Draw.io component diagrams (`agent_core.xml`, `system_component.xml`).
- `.agent/skills/` — Local agent skills.

Planned paths (not yet scaffolded; follow `docs/ADR-v2-accepted.md` when creating):
- `plugins/template_mcp_server/` (MCP server template + `echidna` reference plugin)

## Commands & Verification

Run all commands from the repository root (`c:\HCMUT\4. Senior\Specialized Project\test-project`) using the project virtual environment `.venv`:

- **Initial setup (creates `.venv` and installs editable package + dev tools):**
  - `python -m venv .venv`
  - `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`
- **Run full test suite (required after code changes; 46+ tests including async `stdio` MCP tests):**
  - `.\.venv\Scripts\python.exe -m pytest -v`
- **Run focused test suites:**
  - Schemas & interfaces: `.\.venv\Scripts\python.exe -m pytest tests/schemas tests/core/test_interfaces.py`
  - AgentCore & LLM/CLI: `.\.venv\Scripts\python.exe -m pytest tests/llm tests/core tests/cli tests/integration/test_agent_loop_e2e.py -v`
  - MCP hub & servers: `.\.venv\Scripts\python.exe -m pytest tests/core/test_mcp_hub.py tests/mcp_servers`
  - Storage & trace logger: `.\.venv\Scripts\python.exe -m pytest tests/memory -v`
  - Reports & evaluation harness: `.\.venv\Scripts\python.exe -m pytest tests/report tests/eval -v`
  - Walking Skeleton (`slither` + `foundry` over `stdio`): `.\.venv\Scripts\python.exe -m pytest tests/integration/test_walking_skeleton.py -v`
- **Foundry PATH on Windows (if invoking live `forge`/`cast`/`anvil`):**
  - `$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"`
- **Lint & format check (required after code changes):**
  - `.\.venv\Scripts\ruff.exe check veriagent tests`
  - `.\.venv\Scripts\ruff.exe format --check veriagent tests`
- **Auto-fix lint & format (modifies files):**
  - `.\.venv\Scripts\ruff.exe check --fix veriagent tests`
  - `.\.venv\Scripts\ruff.exe format veriagent tests`

## Non-Negotiable Architecture Rules

Every change to VeriAgent code MUST obey all rules below. Do not bypass, weaken, or defer them.

### 1. MCP-Only Tool Execution via `stdio` (D1, D14)
- **Every audit tool MUST run in an isolated MCP server** (Python `mcp` SDK / FastMCP) over `stdio` JSON-RPC (`initialize` -> `tools/list` -> `tools/call`).
- **Never** build in-process Python tool adapters (`BaseAdapter` calling `slither`/`forge`/`w3goaudit`/`ocr` directly inside `AgentCore`).
- `core/mcp_hub.py` (`McpClientHub`) is the sole MCP client hub, loaded from `mcp_servers.json`, using `server.tool` namespacing (`fs.*`, `slither.*`, `w3goaudit.*`, `ocr.*`, `foundry.*`, `onchain.*`, `echidna.*`).
- Server lifecycle & resilience: lazy-start, health-check on `initialize`, auto-restart at most 2 times on crash, then record `ToolRun(status="ERROR")` instead of hanging the session.
- Enforce client-side timeout from `_meta.veriagent.timeout_s`; on timeout send `notifications/cancelled` and kill the process group.
- Return large outputs (raw JSON, `-vvvv` traces) as summary `structuredContent` + resource URI (`veriagent://runs/<id>/...`) with `sha256`.
- Separate business errors (`CallToolResult.isError = true`, recoverable e.g. PoC compile error) from JSON-RPC/transport errors.

### 2. No Hard-Coded Tools in FSM / Open-Closed Core (D2, D5, D14)
- **Never hard-code** tool names, phase whitelists, or read-only/side-effect tables inside `AgentLoop`, `Planner`, or `Orchestrator`.
- Adding a new MCP server/tool in `mcp_servers.json` MUST require **zero code edits** in `veriagent/core/`.
- Derive phase eligibility, safety hints, capability groups, execution order, and timeouts dynamically from `tools/list` metadata:
  - `annotations.readOnlyHint` / `annotations.destructiveHint`
  - `_meta.veriagent.phases` (`SCOPING`, `RECON`, `HYPOTHESIS`, `VERIFY`)
  - `_meta.veriagent.capability` (`structure`, `static`, `dynamic`, `fuzz`, `onchain`)
  - `_meta.veriagent.stage` (`1: structure` -> `2: static` -> `3: dynamic/fuzz` -> `4: onchain`)
  - `_meta.veriagent.timeout_s`
- Use native LLM tool-calling generated dynamically from `tools/list` (layer `L4`). Only two internal core meta-tools are allowed outside MCP: `propose_hypotheses` and `request_phase_transition`.

### 3. Full-Tool Verification & Coverage Gate (D2, D4)
- **No hypothesis may be closed or concluded until it passes `ICoverageGate`.**
- Every tool in the verification capability groups MUST have a valid `ToolRun` tied to `hypothesis_id`:
  - Tool target/location arguments must intersect `hypothesis.target_location` (reject irrelevant/no-op calls).
  - Acceptable statuses: `ok`, `not_applicable` (**returned by the MCP server itself with technical reason—never skipped by the LLM**), or `failed` after exhausting retries.
- Enforce verification `stage` ordering in code; LLM supplies call arguments and PoC code.
- Use two-tier execution: project-level scans cached in `RECON`, plus hypothesis-level MCP query/verify calls in `VERIFY`.
- Keep LLM central across all phases, but **code owns phase transitions**:
  - `RECON` cannot exit until all tools with `phase ∋ RECON` have completed project-level runs.
  - In `HYPOTHESIS`/`VERIFY`, cap `AuditPlan` at `<= 3` steps; force re-plan immediately after any side-effect tool or failed step.
  - `Reflect` is **rule-based in code** (status, Coverage Gate, budget, stuck detection); only call the LLM when re-planning or repairing.

### 4. Evidence-First, L1/L2/L3 Levels & Code-Owned Verdicts (D3, D11)
- **LLMs must never write `finding_updates` or directly assign `CONFIRMED` / `REJECTED`.** Code computes `verification_level` and final status deterministically from `ToolRun` + `Evidence`:
  - **`L3` (`Reproduced`)**: Foundry PoC or fuzz/Echidna counterexample passing PoC Lint.
  - **`L2` (`Traced`)**: Public-entrypoint `CODE_TRACE` + authorization/guard check confirming reachability.
  - **`L1` (`Rule-matched`)**: Static alert/rule verified at exact source lines.
- **Verdict rules (enforced in code):**
  - `CONFIRMED`: `L3`, OR (`L2` + `L1` from `>= 2` independent engines). Always record `verification_level`.
  - `REJECTED`: Passed `ICoverageGate` AND `>= 1` `ToolRun` proving a valid guard/unreachability (e.g., revert at named guard, `w3goaudit` auth protection, or unreachable call graph).
  - `UNVERIFIED`: All other cases (budget limit, unrecoverable build error, insufficient evidence).
- **PoC Lint (mandatory inside `foundry` MCP server before/after `forge test`):**
  - Forbid `vm.store`, `vm.etch`, `vm.ffi`, and `vm.prank`/`vm.startPrank` impersonating privileged roles (`owner`, `admin`, `governance`) unless privileges were legitimately acquired earlier in the exploit.
  - Require actual calls to the target contract and `assert*` checks on target contract state or balances.

### 5. Project Findings Store (SQLite) & Data Contracts (D6, D11)
- Persist cross-session incremental findings in `memory/project_store.sqlite` with tables: `projects`, `files(path, sha256)`, `hypotheses`, `findings`, `evidence`, `tool_runs`, and N-to-N join table `hypothesis_evidence`.
- On new sessions for an existing project: re-hash `.sol` files (`sha256`), keep unchanged findings, mark affected hypotheses `STALE`, inject prior findings summary into prompt layer `L5`, and re-run `ICoverageGate` only for new `OPEN` or `STALE` hypotheses.
- Also write per-session JSON snapshots atomically (`temp-file` + `rename`) for audit trail.
- **System generates all IDs** (ULID / prefixed UUID); LLM only references existing IDs.
- Use a fixed `vulnerability_type` `Enum` mapped to SWC/OWASP/DASP10, compute `severity` in code via the `Impact x Likelihood` matrix, and enforce valid transitions for `HypothesisStatus` (`OPEN`, `IN_PROGRESS`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`).

### 6. Sandbox, On-Chain & Cost Boundaries (D7, D9, D10, D12, D13)
- **Never modify the user's target project directory.** Copy targets to `.veriagent/workspaces/<audit_id>/`; auto-scaffold single `.sol` files with vendored offline `forge-std` and multi-solc (`vm.deployCode`).
- Pass the isolated workspace as MCP `roots` to every server; servers enforce path boundaries internally.
- Force `FOUNDRY_FFI=false` and `fs_permissions=[]` when executing `forge` or `echidna`.
- `onchain` server is read-only (`cast call`, `cast storage`) against a local `anvil` fork configured via optional `OnchainTarget`; if absent, return `not_applicable`.
- Enforce `AuditContext` token budget (`30k–40k` tokens) and `BudgetConfig` (`max_steps`, `max_steps_per_phase`, `max_duration_s`, `max_tokens`, `max_cost_usd`, `max_plan_retries`, `max_poc_repairs=3`, `max_hypotheses_verified`).
- **Single cache owner:** `Orchestrator` caches `readOnlyHint=true` calls keyed by `(server.tool, args_hash, workspace_epoch)`, incrementing `workspace_epoch` on any file write. Trigger stuck handling on `>= 2` identical calls in the same epoch.
- Keep interfaces acyclic (D10): `IPlanning -> PlannerOutput`, inject `IApprovalPolicy` into `AgentLoop`, expose `IToolCatalog` to `Planner`, and route all REPL `/run` commands through `Orchestrator` -> `McpClientHub` (feeding `DENIED` back into `execution_feedback`).
- Log every LLM and MCP call to `workspaces/<audit_id>/trace.jsonl` (model, temperature=`0.0`, tokens, cost, latency, server/binary version, `args_hash`, status, `resource_uri`).

## Implementation Sequence & Handoff Checks

Follow the dependency order in `docs/ADR-v2-accepted.md` (§4):
1. `veriagent/schemas/` (D7, D11) and `veriagent/core/interfaces.py` (D10).
2. `McpClientHub` (D1) + `slither` & `foundry` (with PoC Lint) walking skeleton.
3. Remaining MCP servers (`fs`, `w3goaudit`, `ocr`, `onchain`) + `plugins/template_mcp_server/` (`echidna`, D14).
4. `memory/project_store.sqlite` (D6) + `trace.jsonl` logger (D13).
5. `AgentCore` (`Orchestrator`, `CoverageGate`, `ContextManager`, `Planner`, `AgentLoop`, `ModeController`/REPL).
6. `ReportGenerator` + `veriagent/eval/` (`chat_only` & `manual_tools` baselines, `N >= 3` runs, D8).

Before concluding any implementation change:
- Run `.\.venv\Scripts\python.exe -m pytest` and confirm all tests pass.
- Run `.\.venv\Scripts\ruff.exe check veriagent tests` and `.\.venv\Scripts\ruff.exe format --check veriagent tests` with zero errors.
- Verify no hard-coded tool names or direct subprocess tool calls were introduced in `veriagent/core/`.
- Verify no code path lets LLM output directly set `CONFIRMED` or bypass `ICoverageGate`.
- Do not commit secrets, API keys, RPC credentials, or generated `.veriagent/workspaces/` artifacts.
- Keep `Report/Contents/Chapter3/` and `diagram/` updated when implementation diverges from older report drafts.
