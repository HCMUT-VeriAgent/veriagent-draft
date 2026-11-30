# Plan — Giai đoạn 1: Nền tảng Schemas, Interfaces & MCP Walking Skeleton

- **Date:** 2026-11-28
- **References:** `AGENTS.md`, `docs/ADR-v2-accepted.md` (D1, D2, D3, D7, D9, D10, D11)

**Approach:** Xây dựng trọn vẹn lớp hợp đồng dữ liệu (`veriagent/schemas/`), giao diện phi chu trình (`veriagent/core/interfaces.py`), và bộ khung Walking Skeleton MCP qua `stdio` (`veriagent/core/mcp_hub.py` + 2 MCP server `slither`, `foundry` có PoC Lint) theo đúng thứ tự phụ thuộc Bước 1–2 của `docs/ADR-v2-accepted.md` và các ràng buộc cứng trong `AGENTS.md`. Toàn bộ unit test chạy độc lập offline (mock subprocess hoặc dummy stdio server), tách riêng integration test gọi binary `slither`/`forge` thật.

> **Ghi nhận môi trường hiện tại:**
> - `.venv` đang cài `mcp 2.3.0`: SDK v2 đổi tên `FastMCP` thành `MCPServer` (`from mcp.server.mcpserver import MCPServer`) và hỗ trợ trực tiếp `annotations`, `meta`, `structured_output` trên `@server.tool(...)`.
> - Máy đã có `slither.exe` và `solc.exe`; chưa có `forge` trên `PATH` Windows.

---

## Scope

- **In:**
  - Hoàn thiện khung dự án và thư mục fixtures test dùng chung (Bước 1).
  - Toàn bộ Pydantic schemas (D7, D11) và `Protocol` interfaces (D10) (Bước 2).
  - `McpClientHub` (D1, D2) + 2 MCP server `slither` & `foundry` kèm `poc_lint` (D1, D3, D9) chạy end-to-end qua `stdio` (Bước 3).
  - Bộ unit test + walking skeleton test đi kèm từng module.
- **Out:**
  - Các MCP server còn lại (`fs`, `w3goaudit`, `ocr`, `onchain`, plugin `echidna`).
  - `memory/project_store.sqlite`, `trace.jsonl`, `AgentCore` (`AgentLoop`, `Planner`, `Orchestrator`, `CoverageGate`), `ReportGenerator`, `veriagent/eval/`.

---

## Action Items

### Bước 1 — Khung dự án, `.gitignore`, `mcp_servers.json` & `pytest`
- [x] Khởi tạo `pyproject.toml`, `.gitignore`, `mcp_servers.json`, cấu trúc `veriagent/{schemas,core,mcp_servers}/`, `tests/test_smoke.py` và xác minh `pytest` + `ruff`.
- [ ] Thêm `tests/fixtures/vulnerable_vault.sol` và `tests/fixtures/poc_samples/` (mẫu PoC hợp lệ & mẫu PoC gian lận `vm.store`/`vm.ffi`/`vm.prank(owner)`) làm dữ liệu dùng chung cho unit test và Walking Skeleton.

### Bước 2 — Cài đặt `veriagent/schemas/` (D7, D11) & `veriagent/core/interfaces.py` (D10)
- [ ] Tạo `veriagent/schemas/ids.py`: hàm sinh ID hệ thống bằng ULID có tiền tố (`AUD-`, `HYP-`, `EV-`, `RUN-`, `FND-`, `STP-`, `PLN-`) — đảm bảo LLM không tự đặt ID.
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py` — kiểm tra tính duy nhất, định dạng tiền tố ULID.
- [ ] Tạo `veriagent/schemas/taxonomy.py`: `VulnerabilityType(StrEnum)` cố định ánh xạ SWC/OWASP/DASP10 (`VULNERABILITY_STANDARD_MAP`), `Impact`, `Likelihood`, `Severity`, và hàm tất định `compute_severity(impact, likelihood)`.
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py` — kiểm tra mọi `VulnerabilityType` đều có mapping chuẩn và đủ 9 ô ma trận `Impact x Likelihood`.
- [ ] Tạo `veriagent/schemas/entities.py`: `CodeLocation`, `ContractSummary`, `ContractContext`, `ToolRunStatus` (`ok`, `not_applicable`, `failed`, `error`, `timeout`), `ToolRun`, `EvidenceType`, `Evidence` (hỗ trợ liên kết N–N `hypothesis_evidence`), `VerificationLevel` (`L1`, `L2`, `L3`), `HypothesisStatus` (`OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`) + bảng chuyển trạng thái `validate_hypothesis_transition()`, `VulnerabilityHypothesis`, `AuditFinding`.
  - **Unit test:** `tests/schemas/test_entities_and_transitions.py` — kiểm tra chuyển trạng thái hợp lệ/cấm (vd: từ chối `REJECTED -> CONFIRMED`), serialize/deserialize JSON khép kín, và ràng buộc `AuditFinding` luôn lưu `verification_level`.
- [ ] Tạo `veriagent/schemas/budget.py`: `BudgetConfig` (đủ 8 trường D7, mặc định `max_poc_repairs=3`), `OnchainTarget`, `AuditPhase`, `OperationMode`, `AuditTaskRequest`, `LoopStage`, `LoopState`, `AuditSessionOutput`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra validate giới hạn âm/0, giá trị mặc định `max_poc_repairs=3`, `OnchainTarget` tùy chọn.
- [ ] Tạo `veriagent/schemas/planning.py`: `ToolCapability`, `ToolMeta` (`phases`, `capability`, `stage`, `timeout_s`), `ToolSpec` (từ `tools/list` + `annotations`), `PlanStep`, `AuditPlan` (validator giới hạn `<= 3` bước cho `HYPOTHESIS`/`VERIFY`), `HypothesisProposal`, `PlanningRequest` (kèm `user_instruction`), `PlannerOutput` (chỉ gồm `plan`, `hypothesis_proposals`, `transition_hint` — cấm `finding_updates`).
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra từ chối kế hoạch `> 3` bước ở `VERIFY`, phát hiện chu trình `depends_on`, từ chối trường `finding_updates` (`extra="forbid"`).
- [ ] Tạo `veriagent/schemas/execution.py`: `ApprovalStatus`, `ApprovalDecision`, `ExecutionRequest` (có `hypothesis_id`), `ExecutionError` (tách `is_business_error` & `recoverable`), `ExecutionResult`, `CoverageItem`, `CoverageReport`, `ContextRequest`, `AuditContext`, `ContextUpdateRequest`, `ContextUpdateResult`, và export thống nhất qua `veriagent/schemas/__init__.py`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra round-trip JSON và phân biệt lỗi nghiệp vụ vs lỗi transport.
- [ ] Tạo `veriagent/core/interfaces.py`: định nghĩa bộ `typing.Protocol` phi chu trình theo D10 (`IAuditControl`, `IPlanning`, `IApprovalPolicy`, `IActionExecution`, `IToolCatalog`, `IMcpHub`, `ICoverageGate`, `IContextAccess`, `IMemoryAccess`, `IReasoning`, `IAuditReport`).
  - **Unit test:** `tests/core/test_interfaces.py` — kiểm tra `@runtime_checkable` với stub implementation, xác nhận không có circular import và đúng chữ ký trả về (`IPlanning -> PlannerOutput`, `ICoverageGate -> CoverageReport`).

### Bước 3 — Cài đặt `core/mcp_hub.py` (D1) & 2 MCP Server mẫu (`slither`, `foundry` có PoC Lint)
- [ ] Tạo `veriagent/mcp_servers/common.py`: kiểm tra ranh giới đường dẫn theo MCP `roots` (`assert_within_roots`), bộ lưu artifact lớn trả về tóm tắt + `resource_uri` (`veriagent://runs/<id>/...`) + `sha256`, hàm chạy subprocess có timeout & kill process group, và helper tạo `_meta.veriagent`.
  - **Unit test:** `tests/mcp_servers/test_common_sandbox.py` — kiểm tra chặn path traversal (`../`, symlink thoát workspace), kiểm tra tính `sha256` & đọc lại resource URI.
- [ ] Tạo `veriagent/mcp_servers/poc_lint.py`: bộ PoC Linter tĩnh thuần Python (D3) kiểm tra file `.t.sol`: cấm `vm.store`, `vm.etch`, `vm.ffi`, cấm `vm.prank`/`vm.startPrank` giả danh vai trò đặc quyền (`owner`/`admin`/`governance`) nếu chưa chiếm quyền hợp lệ, bắt buộc có lời gọi hàm tới contract mục tiêu và `assert*` kiểm tra trạng thái/số dư mục tiêu.
  - **Unit test:** `tests/mcp_servers/test_poc_lint.py` — kiểm tra pass với PoC reentrancy chuẩn, fail với từng loại vi phạm (`vm.ffi`, `vm.store`, `vm.etch`, `vm.prank(owner)`, thiếu target call, assert vô nghĩa `assertTrue(true)`).
- [ ] Tạo `veriagent/mcp_servers/slither_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("slither")`) khai báo đủ `ToolAnnotations(readOnlyHint=True, destructiveHint=False)` và `_meta.veriagent` cho 5 tool (`get_ast`, `get_inheritance_graph`, `get_call_graph`, `run_detectors`, `query_findings`), kèm noise-reduction pipeline và resource handler `veriagent://runs/{run_id}/{artifact}`.
  - **Unit test:** `tests/mcp_servers/test_slither_server.py` — mock đầu ra JSON của Slither để kiểm tra lọc `Optimization`/`pragma`, gom nhóm trùng lặp, `query_findings` lọc theo `target_location`, trả `not_applicable` khi tệp ngoài phạm vi, và xuất đầy đủ `_meta.veriagent`.
- [ ] Tạo `veriagent/mcp_servers/foundry_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("foundry")`) khai báo `ToolAnnotations` + `_meta.veriagent` cho 4 tool (`compile_project`, `run_test`, `run_fuzz_invariant`, `get_storage_layout`); cưỡng chế `FOUNDRY_FFI=false` & `fs_permissions=[]`; chạy bắt buộc `poc_lint` trước khi `forge test`; trả `CallToolResult(isError=True)` recoverable khi lỗi biên dịch Solidity; lưu trace `-vvvv` qua resource URI.
  - **Unit test:** `tests/mcp_servers/test_foundry_server.py` — mock `forge` subprocess để kiểm tra: từ chối chạy `forge test` nếu `poc_lint` fail, truyền đúng env `FOUNDRY_FFI=false`, phân loại lỗi compile (`isError=True`), và cắt gọn trace lớn sang resource URI + `sha256`.
- [ ] Tạo `veriagent/core/mcp_hub.py`: cài đặt `McpClientHub` (thực thi `IToolCatalog` & `IMcpHub`): nạp `mcp_servers.json`, lazy-start tiến trình `stdio` kèm MCP `roots`, health-check lúc `initialize` (lưu `serverInfo.version`), ánh xạ `tools/list` thành `ToolSpec` theo namespace `server.tool` (không hard-code danh sách tool), timeout phía client từ `_meta.veriagent.timeout_s` gửi `notifications/cancelled` + kill process group, tự restart tối đa 2 lần khi crash trước khi trả `ToolRun(status="error")`, và tách lỗi `isError` khỏi lỗi JSON-RPC/transport.
  - **Unit test:** `tests/core/test_mcp_hub.py` + `tests/fixtures/dummy_mcp_server.py` — kiểm tra giao thức `stdio` thật với dummy server: lazy-start, `tools/list` đọc đúng `_meta.veriagent` & namespace `dummy.*`, timeout gửi cancel và không treo, giả lập crash 1–2 lần tự phục hồi, crash lần 3 trả `ToolRun(status="error")`, và phân biệt business error vs transport error.
- [ ] Tạo Walking Skeleton test: `tests/integration/test_walking_skeleton.py` — dùng `McpClientHub` thật spawn đồng thời `slither_server` và `foundry_server` qua `stdio`, kiểm chứng `initialize` → `tools/list` (đủ metadata `_meta.veriagent` và lọc theo `AuditPhase`) → `tools/call` (PoC Lint chặn mẫu gian lận qua JSON-RPC thật; nhánh gọi binary `slither`/`forge` thật gắn `@pytest.mark.integration` và tự skip nếu thiếu binary trên máy).

---

## Validation

- [ ] Chạy toàn bộ test suite: `.\.venv\Scripts\python.exe -m pytest`
- [ ] Chạy kiểm tra lint và format: `.\.venv\Scripts\ruff.exe check veriagent tests` và `.\.venv\Scripts\ruff.exe format --check veriagent tests`
- [ ] Rà soát thủ công: không có tên tool hard-code hay lệnh gọi `slither`/`forge` trực tiếp trong `veriagent/core/`, và `PlannerOutput` không cho phép LLM ghi `finding_updates`.

---

## Open Questions

1. **SDK MCP v2 vs v1:** `.venv` hiện cài `mcp 2.3.0` (`MCPServer` từ `mcp.server.mcpserver`, hỗ trợ sẵn `meta=`/`annotations=`). Dùng luôn **`MCPServer` của `mcp>=2.0`** (khuyến nghị) hay ghim `mcp<2` để giữ tên import `FastMCP` cũ?
2. **Môi trường Foundry:** Trên máy hiện chưa có `forge` trên `PATH` Windows. Dự định cài `foundryup` bản native Windows hay chạy qua WSL cho integration test Bước 3?
