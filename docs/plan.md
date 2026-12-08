# Plan — Giai đoạn 1: Nền tảng Schemas, Interfaces & MCP Walking Skeleton

> [!NOTE]
> **Status: `SUPERSEDED` (Tài liệu lịch sử — Giai đoạn 1 đến Giai đoạn 6 đã hoàn thành triển khai lõi).**
>
> Kế hoạch dưới đây ghi nhận phạm vi triển khai ban đầu ngày `2026-11-28` cho Bước 1–3. Hiện tại toàn bộ kiến trúc cốt lõi của VeriAgent (Schemas, Interfaces, `McpClientHub`, 4 MCP server `fs`/`slither`/`w3goaudit`/`foundry` + PoC Lint, `ProjectStore` SQLite + `trace.jsonl`, `AgentCore` 5 pha + Autonomous/REPL, `ReportGenerator`, `veriagent/eval/` với 129 test pass) đã được hiện thực hóa.
> - Tài liệu kiến trúc chuẩn hiện hành: [`docs/ADR-v2-accepted.md`](ADR-v2-accepted.md)
> - Tài liệu hệ thống & hướng dẫn sử dụng hiện tại: [`README.md`](../README.md) và [`docs/howtorun.md`](howtorun.md)
> - Các hạng mục mở rộng còn lại (`enabled: false` trong `mcp_servers.json`): `ocr_server.py`, `onchain_server.py`, và plugin mẫu `plugins/template_mcp_server/` (`echidna`).

- **Date:** 2026-11-28 *(Đánh dấu Superseded: 2026-12-07)*
- **References:** [`AGENTS.md`](../AGENTS.md), [`docs/ADR-v2-accepted.md`](ADR-v2-accepted.md) (D1, D2, D3, D7, D9, D10, D11)

**Approach (Lịch sử Giai đoạn 1):** Xây dựng trọn vẹn lớp hợp đồng dữ liệu (`veriagent/schemas/`), giao diện phi chu trình (`veriagent/core/interfaces.py`), và bộ khung Walking Skeleton MCP qua `stdio` (`veriagent/core/mcp_hub.py` + 2 MCP server `slither`, `foundry` có PoC Lint) theo đúng thứ tự phụ thuộc Bước 1–2 của `docs/ADR-v2-accepted.md` và các ràng buộc cứng trong `AGENTS.md`. Toàn bộ unit test chạy độc lập offline (mock subprocess hoặc dummy stdio server), tách riêng integration test gọi binary `slither`/`forge` thật.

> **Ghi nhận môi trường tại thời điểm lập kế hoạch (`2026-11-28` — đã cập nhật):**
> - `.venv` dùng `mcp` SDK v2 (`MCPServer` từ `mcp.server.mcpserver`, hỗ trợ trực tiếp `annotations`, `meta`, `structured_content` trên `@server.tool(...)`) — đã chốt sử dụng `MCPServer`.
> - Foundry (`forge`/`cast`/`anvil` bản native Windows tại `%USERPROFILE%\.foundry\bin`), `slither`, `solc-select`, và `w3goaudit` (`%USERPROFILE%\go\bin`) hiện đều đã cài đặt và kiểm chứng qua test `stdio`.

---

## Scope (Lịch sử Giai đoạn 1)

- **In (Đã hoàn thành):**
  - Hoàn thiện khung dự án và thư mục fixtures test dùng chung (Bước 1).
  - Toàn bộ Pydantic schemas (D7, D11) và `Protocol` interfaces (D10) (Bước 2).
  - `McpClientHub` (D1, D2) + 2 MCP server `slither` & `foundry` kèm `poc_lint` (D1, D3, D9) chạy end-to-end qua `stdio` (Bước 3).
  - Bộ unit test + walking skeleton test đi kèm từng module.
- **Out ở Giai đoạn 1 (Trạng thái hiện tại):**
  - ✅ Đã hoàn thành sau Giai đoạn 1: `fs_server.py`, `w3goaudit_server.py`, `memory/project_store.sqlite` (`project_store.py`), `trace_logger.py`, `LLMClient`, `AgentCore` (`AgentLoop`, `Planner`, `Orchestrator`, `CoverageGate`, `VerdictEngine`, `ContextManager`), CLI & `ModeController` (Autonomous/REPL + Workspace Isolation + Build Cache), `ReportGenerator`, `veriagent/eval/`.
  - ⏳ Còn dự kiến cho các đợt sau: `ocr_server.py`, `onchain_server.py`, `plugins/template_mcp_server/` (`echidna`).

---

## Action Items (Giai đoạn 1 — Đã hoàn tất)

### Bước 1 — Khung dự án, `.gitignore`, `mcp_servers.json` & `pytest`
- [x] Khởi tạo `pyproject.toml`, `.gitignore`, `mcp_servers.json`, cấu trúc `veriagent/{schemas,core,mcp_servers}/`, `tests/test_smoke.py` và xác minh `pytest` + `ruff`.
- [x] Thêm `tests/fixtures/vulnerable_vault.sol` và `tests/fixtures/poc_samples/` (mẫu PoC hợp lệ & mẫu PoC gian lận `vm.store`/`vm.ffi`/`vm.prank(owner)`) làm dữ liệu dùng chung cho unit test và Walking Skeleton.

### Bước 2 — Cài đặt `veriagent/schemas/` (D7, D11) & `veriagent/core/interfaces.py` (D10)
- [x] Tạo `veriagent/schemas/ids.py`: hàm sinh ID hệ thống bằng ULID có tiền tố (`AUD-`, `HYP-`, `EV-`, `RUN-`, `FND-`, `STP-`, `PLN-`, `EXE-`).
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py`.
- [x] Tạo `veriagent/schemas/taxonomy.py`: `VulnerabilityType(StrEnum)` ánh xạ SWC/OWASP/DASP10 (`VULNERABILITY_STANDARD_MAP`), `Impact`, `Likelihood`, `Severity`, `compute_severity(impact, likelihood)` (sau đó bổ sung thêm `VULNERABILITY_DEFAULT_RISK`, `assess_impact_likelihood`, `VULNERABILITY_RECOMMENDATION_MAP`, `recommendation_for`).
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py`.
- [x] Tạo `veriagent/schemas/entities.py`: `CodeLocation`, `ContractSummary`, `ContractContext`, `ToolRunStatus`, `ToolRun`, `EvidenceType`, `Evidence`, `VerificationLevel` (`L1`, `L2`, `L3`), `HypothesisStatus` (`OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`) + `validate_hypothesis_transition()`, `VulnerabilityHypothesis`, `AuditFinding`.
  - **Unit test:** `tests/schemas/test_entities_and_transitions.py`.
- [x] Tạo `veriagent/schemas/budget.py`: `BudgetConfig` (đủ 8 trường D7, mặc định `max_poc_repairs=3`), `OnchainTarget`, `AuditPhase`, `OperationMode`, `AuditTaskRequest`, `LoopStage`, `LoopState`, `AuditSessionOutput`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py`.
- [x] Tạo `veriagent/schemas/planning.py`: `ToolCapability`, `ToolMeta`, `ToolSpec`, `PlanStep`, `AuditPlan` (validator `<= 3` bước cho `HYPOTHESIS`/`VERIFY`), `HypothesisProposal`, `PlanningRequest` (kèm `user_instruction`), `PlannerOutput` (cấm `finding_updates` với `extra="forbid"`).
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py`.
- [x] Tạo `veriagent/schemas/execution.py`: `ApprovalStatus`, `ApprovalDecision`, `ExecutionRequest`, `ExecutionError`, `ToolOutput`, `ExecutionResult`, `CoverageItem`, `CoverageReport`, `ContextRequest`, `AuditContext`, `ContextUpdateRequest`, `ContextUpdateResult`, export qua `veriagent/schemas/__init__.py`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py`.
- [x] Tạo `veriagent/core/interfaces.py`: bộ `typing.Protocol` phi chu trình theo D10 (`IAuditControl`, `IPlanning`, `IApprovalPolicy`, `IActionExecution`, `IToolCatalog`, `IMcpHub`, `ICoverageGate`, `IContextAccess`, `IMemoryAccess`, `IReasoning`, `IAuditReport`).
  - **Unit test:** `tests/core/test_interfaces.py`.

### Bước 3 — Cài đặt `core/mcp_hub.py` (D1) & 2 MCP Server mẫu (`slither`, `foundry` có PoC Lint)
- [x] Tạo `veriagent/mcp_servers/common.py`: kiểm tra ranh giới đường dẫn theo MCP `roots` (`resolve_within_roots`), `ArtifactStore` trả về `resource_uri` (`veriagent://runs/<id>/...`) + `sha256`, `run_subprocess_isolated`, và `veriagent_meta`.
  - **Unit test:** `tests/mcp_servers/test_common_sandbox.py`.
- [x] Tạo `veriagent/mcp_servers/poc_lint.py`: bộ PoC Linter tĩnh thuần Python (D3) kiểm tra file `.t.sol` (chặn `vm.store`, `vm.etch`, `vm.ffi`, privileged `vm.prank`, kiểm tra gọi hàm mục tiêu & assert, tách test phòng thủ `verify_guard`).
  - **Unit test:** `tests/mcp_servers/test_poc_lint.py`.
- [x] Tạo `veriagent/mcp_servers/slither_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("slither")`) với 5 tool (`get_ast`, `get_inheritance_graph`, `get_call_graph`, `run_detectors`, `query_findings`).
  - **Unit test:** `tests/mcp_servers/test_slither_server.py`.
- [x] Tạo `veriagent/mcp_servers/foundry_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("foundry")`) với 4 tool (`compile_project`, `run_test`, `run_fuzz_invariant`, `get_storage_layout`), cưỡng chế `FOUNDRY_FFI=false` & `fs_permissions=[]`, tích hợp PoC Lint và `test_contract_code` atomic.
  - **Unit test:** `tests/mcp_servers/test_foundry_server.py`.
- [x] Tạo `veriagent/core/mcp_hub.py`: `McpClientHub` nạp `mcp_servers.json`, phase-aware lazy-start, health-check `initialize`, `tools/list`, timeout `_meta.veriagent.timeout_s` + `notifications/cancelled`, auto-restart tối đa 2 lần, phân tách business vs transport error.
  - **Unit test:** `tests/core/test_mcp_hub.py` + `tests/fixtures/dummy_mcp_server.py`.
- [x] Tạo Walking Skeleton test: `tests/integration/test_walking_skeleton.py`.

---

## Validation (Đã xác minh)

- [x] Toàn bộ test suite `.\.venv\Scripts\python.exe -m pytest -v`: **129/129 passed**.
- [x] Kiểm tra lint & format `.\.venv\Scripts\ruff.exe check veriagent tests` và `ruff format --check veriagent tests`: **0 lỗi**.
- [x] Kiểm tra tự động không hard-code tool hay subprocess trong `veriagent/core/`: `tests/core/test_no_hardcoded_tools.py` passed.

---

## Open Questions (Đã chốt — Lịch sử)

1. **SDK MCP v2 vs v1:** Đã chốt sử dụng **`MCPServer`** của `mcp>=2` (`from mcp.server.mcpserver import MCPServer`) hỗ trợ trực tiếp `annotations` và `meta`.
2. **Môi trường Foundry:** Đã cài đặt Foundry native Windows (`%USERPROFILE%\.foundry\bin`) và xác minh integration test thực thi `forge` thành công.
