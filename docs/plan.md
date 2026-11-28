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
- [x] Thêm `tests/fixtures/vulnerable_vault.sol` và `tests/fixtures/poc_samples/` (mẫu PoC hợp lệ & mẫu PoC gian lận `vm.store`/`vm.ffi`/`vm.prank(owner)`) làm dữ liệu dùng chung cho unit test và Walking Skeleton.

### Bước 2 — Cài đặt `veriagent/schemas/` (D7, D11) & `veriagent/core/interfaces.py` (D10)
- [x] Tạo `veriagent/schemas/ids.py`: hàm sinh ID hệ thống bằng ULID có tiền tố (`AUD-`, `HYP-`, `EV-`, `RUN-`, `FND-`, `STP-`, `PLN-`) — đảm bảo LLM không tự đặt ID.
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py` — kiểm tra tính duy nhất, định dạng tiền tố ULID.
- [x] Tạo `veriagent/schemas/taxonomy.py`: `VulnerabilityType(StrEnum)` cố định ánh xạ SWC/OWASP/DASP10 (`VULNERABILITY_STANDARD_MAP`), `Impact`, `Likelihood`, `Severity`, và hàm tất định `compute_severity(impact, likelihood)`.
  - **Unit test:** `tests/schemas/test_ids_and_taxonomy.py` — kiểm tra mọi `VulnerabilityType` đều có mapping chuẩn và đủ 9 ô ma trận `Impact x Likelihood`.
- [x] Tạo `veriagent/schemas/entities.py`: `CodeLocation`, `ContractSummary`, `ContractContext`, `ToolRunStatus` (`ok`, `not_applicable`, `failed`, `error`, `timeout`), `ToolRun`, `EvidenceType`, `Evidence` (hỗ trợ liên kết N–N `hypothesis_evidence`), `VerificationLevel` (`L1`, `L2`, `L3`), `HypothesisStatus` (`OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`) + bảng chuyển trạng thái `validate_hypothesis_transition()`, `VulnerabilityHypothesis`, `AuditFinding`.
  - **Unit test:** `tests/schemas/test_entities_and_transitions.py` — kiểm tra chuyển trạng thái hợp lệ/cấm (vd: từ chối `REJECTED -> CONFIRMED`), serialize/deserialize JSON khép kín, và ràng buộc `AuditFinding` luôn lưu `verification_level`.
- [x] Tạo `veriagent/schemas/budget.py`: `BudgetConfig` (đủ 8 trường D7, mặc định `max_poc_repairs=3`), `OnchainTarget`, `AuditPhase`, `OperationMode`, `AuditTaskRequest`, `LoopStage`, `LoopState`, `AuditSessionOutput`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra validate giới hạn âm/0, giá trị mặc định `max_poc_repairs=3`, `OnchainTarget` tùy chọn.
- [x] Tạo `veriagent/schemas/planning.py`: `ToolCapability`, `ToolMeta` (`phases`, `capability`, `stage`, `timeout_s`), `ToolSpec` (từ `tools/list` + `annotations`), `PlanStep`, `AuditPlan` (validator giới hạn `<= 3` bước cho `HYPOTHESIS`/`VERIFY`), `HypothesisProposal`, `PlanningRequest` (kèm `user_instruction`), `PlannerOutput` (chỉ gồm `plan`, `hypothesis_proposals`, `transition_hint` — cấm `finding_updates`).
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra từ chối kế hoạch `> 3` bước ở `VERIFY`, phát hiện chu trình `depends_on`, từ chối trường `finding_updates` (`extra="forbid"`).
- [x] Tạo `veriagent/schemas/execution.py`: `ApprovalStatus`, `ApprovalDecision`, `ExecutionRequest` (có `hypothesis_id`), `ExecutionError` (tách `is_business_error` & `recoverable`), `ExecutionResult`, `CoverageItem`, `CoverageReport`, `ContextRequest`, `AuditContext`, `ContextUpdateRequest`, `ContextUpdateResult`, và export thống nhất qua `veriagent/schemas/__init__.py`.
  - **Unit test:** `tests/schemas/test_budget_planning_execution.py` — kiểm tra round-trip JSON và phân biệt lỗi nghiệp vụ vs lỗi transport.
- [x] Tạo `veriagent/core/interfaces.py`: định nghĩa bộ `typing.Protocol` phi chu trình theo D10 (`IAuditControl`, `IPlanning`, `IApprovalPolicy`, `IActionExecution`, `IToolCatalog`, `IMcpHub`, `ICoverageGate`, `IContextAccess`, `IMemoryAccess`, `IReasoning`, `IAuditReport`).
  - **Unit test:** `tests/core/test_interfaces.py` — kiểm tra `@runtime_checkable` với stub implementation, xác nhận không có circular import và đúng chữ ký trả về (`IPlanning -> PlannerOutput`, `ICoverageGate -> CoverageReport`).

### Bước 3 — Cài đặt `core/mcp_hub.py` (D1) & 2 MCP Server mẫu (`slither`, `foundry` có PoC Lint)
- [x] Tạo `veriagent/mcp_servers/common.py`: kiểm tra ranh giới đường dẫn theo MCP `roots` (`assert_within_roots`), bộ lưu artifact lớn trả về tóm tắt + `resource_uri` (`veriagent://runs/<id>/...`) + `sha256`, hàm chạy subprocess có timeout & kill process group, và helper tạo `_meta.veriagent`.
  - **Unit test:** `tests/mcp_servers/test_common_sandbox.py` — kiểm tra chặn path traversal (`../`, symlink thoát workspace), kiểm tra tính `sha256` & đọc lại resource URI.
- [x] Tạo `veriagent/mcp_servers/poc_lint.py`: bộ PoC Linter tĩnh thuần Python (D3) kiểm tra file `.t.sol`: cấm `vm.store`, `vm.etch`, `vm.ffi`, cấm `vm.prank`/`vm.startPrank` giả danh vai trò đặc quyền (`owner`/`admin`/`governance`) nếu chưa chiếm quyền hợp lệ, bắt buộc có lời gọi hàm tới contract mục tiêu và `assert*` kiểm tra trạng thái/số dư mục tiêu.
  - **Unit test:** `tests/mcp_servers/test_poc_lint.py` — kiểm tra pass với PoC reentrancy chuẩn, fail với từng loại vi phạm (`vm.ffi`, `vm.store`, `vm.etch`, `vm.prank(owner)`, thiếu target call, assert vô nghĩa `assertTrue(true)`).
- [x] Tạo `veriagent/mcp_servers/slither_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("slither")`) khai báo đủ `ToolAnnotations(readOnlyHint=True, destructiveHint=False)` và `_meta.veriagent` cho 5 tool (`get_ast`, `get_inheritance_graph`, `get_call_graph`, `run_detectors`, `query_findings`), kèm noise-reduction pipeline và resource handler `veriagent://runs/{run_id}/{artifact}`.
  - **Unit test:** `tests/mcp_servers/test_slither_server.py` — mock đầu ra JSON của Slither để kiểm tra lọc `Optimization`/`pragma`, gom nhóm trùng lặp, `query_findings` lọc theo `target_location`, trả `not_applicable` khi tệp ngoài phạm vi, và xuất đầy đủ `_meta.veriagent`.
- [x] Tạo `veriagent/mcp_servers/foundry_server.py`: MCP server chạy độc lập qua `stdio` (`MCPServer("foundry")`) khai báo `ToolAnnotations` + `_meta.veriagent` cho 4 tool (`compile_project`, `run_test`, `run_fuzz_invariant`, `get_storage_layout`); cưỡng chế `FOUNDRY_FFI=false` & `fs_permissions=[]`; chạy bắt buộc `poc_lint` trước khi `forge test`; trả `CallToolResult(isError=True)` recoverable khi lỗi biên dịch Solidity; lưu trace `-vvvv` qua resource URI.
  - **Unit test:** `tests/mcp_servers/test_foundry_server.py` — mock `forge` subprocess để kiểm tra: từ chối chạy `forge test` nếu `poc_lint` fail, truyền đúng env `FOUNDRY_FFI=false`, phân loại lỗi compile (`isError=True`), và cắt gọn trace lớn sang resource URI + `sha256`.
- [x] Tạo `veriagent/core/mcp_hub.py`: cài đặt `McpClientHub` (thực thi `IToolCatalog` & `IMcpHub`): nạp `mcp_servers.json`, lazy-start tiến trình `stdio` kèm MCP `roots`, health-check lúc `initialize` (lưu `serverInfo.version`), ánh xạ `tools/list` thành `ToolSpec` theo namespace `server.tool` (không hard-code danh sách tool), timeout phía client từ `_meta.veriagent.timeout_s` gửi `notifications/cancelled` + kill process group, tự restart tối đa 2 lần khi crash trước khi trả `ToolRun(status="error")`, và tách lỗi `isError` khỏi lỗi JSON-RPC/transport.
  - **Unit test:** `tests/core/test_mcp_hub.py` + `tests/fixtures/dummy_mcp_server.py` — kiểm tra giao thức `stdio` thật với dummy server: lazy-start, `tools/list` đọc đúng `_meta.veriagent` & namespace `dummy.*`, timeout gửi cancel và không treo, giả lập crash 1–2 lần tự phục hồi, crash lần 3 trả `ToolRun(status="error")`, và phân biệt business error vs transport error.
- [x] Tạo Walking Skeleton test: `tests/integration/test_walking_skeleton.py` — dùng `McpClientHub` thật spawn đồng thời `slither_server` và `foundry_server` qua `stdio`, kiểm chứng `initialize` → `tools/list` (đủ metadata `_meta.veriagent` và lọc theo `AuditPhase`) → `tools/call` (PoC Lint chặn mẫu gian lận qua JSON-RPC thật; nhánh gọi binary `slither`/`forge` thật gắn `@pytest.mark.integration` và tự skip nếu thiếu binary trên máy).

---

## Validation

- [x] Chạy toàn bộ test suite: `.\.venv\Scripts\python.exe -m pytest`
- [x] Chạy kiểm tra lint và format: `.\.venv\Scripts\ruff.exe check veriagent tests` và `.\.venv\Scripts\ruff.exe format --check veriagent tests`
- [x] Rà soát thủ công: không có tên tool hard-code hay lệnh gọi `slither`/`forge` trực tiếp trong `veriagent/core/`, và `PlannerOutput` không cho phép LLM ghi `finding_updates`.

---

## Open Questions

1. **SDK MCP v2 vs v1:** `.venv` hiện cài `mcp 2.3.0` (`MCPServer` từ `mcp.server.mcpserver`, hỗ trợ sẵn `meta=`/`annotations=`). Dùng luôn **`MCPServer` của `mcp>=2.0`** (khuyến nghị) hay ghim `mcp<2` để giữ tên import `FastMCP` cũ?
2. **Môi trường Foundry:** Trên máy hiện chưa có `forge` trên `PATH` Windows. Dự định cài `foundryup` bản native Windows hay chạy qua WSL cho integration test Bước 3?


---

# Plan — Giai đoạn 2 (ADR Bước 3): Hoàn thiện Các MCP Server Còn Lại & Plugin Mẫu `echidna`

**Approach:** Cài đặt đầy đủ 4 MCP server còn lại (`fs`, `w3goaudit`, `ocr`, `onchain`) và bộ khung plugin mẫu chuẩn MCP (`plugins/template_mcp_server/` + `echidna`) tuân thủ nghiêm `stdio` JSON-RPC (`MCPServer` của `mcp>=2.0`), ranh giới MCP `roots`, metadata `_meta.veriagent` động, server-owned `not_applicable`, và offload artifact lớn qua `veriagent://runs/<id>/...` + `sha256`. Mở rộng `mcp_servers.json` mà **không sửa bất kỳ dòng nào trong `veriagent/core/`** (chứng minh Open-Closed Core theo D2 & D14).

## Scope

- **In:**
  - `veriagent/mcp_servers/fs_server.py`: `list_project`, `read_file`, `search_code`, `find_symbol`, `write_poc`.
  - `veriagent/mcp_servers/w3goaudit_server.py`: `run_scan`, `query_findings`, `get_auth_and_workflows`.
  - `veriagent/mcp_servers/ocr_server.py`: `run_scan` (rule-based anti-pattern scanner + bộ rule Solidity mặc định).
  - `veriagent/mcp_servers/onchain_server.py`: `anvil_fork_call`, `read_storage` (chỉ đọc trên local Anvil fork, trả `not_applicable` khi không có `OnchainTarget`).
  - `plugins/template_mcp_server/`: template FastMCP/`MCPServer` + tài liệu `_meta.veriagent` + plugin mẫu `echidna_server.py` (`run_echidna`, ép `FOUNDRY_FFI=false`).
  - Bộ unit test offline và test tích hợp qua `McpClientHub` (`stdio`) cho từng server.
- **Out:**
  - `memory/project_store.sqlite` và `trace.jsonl` (ADR Bước 4).
  - `AgentCore` (`Orchestrator`, `CoverageGate`, `ContextManager`, `Planner`, `AgentLoop`, `ModeController`) (ADR Bước 5).

## Action Items

### 3.1 — `fs` MCP Server (ưu tiên triển khai trước)
- [x] Tạo `veriagent/mcp_servers/fs_server.py` với 5 tool chuẩn MCP + kiểm tra MCP `roots`:
  - `list_project` (`readOnlyHint=True`, `phases=[SCOPING, RECON]`, `capability=structure`, `stage=1`).
  - `read_file` (`readOnlyHint=True`, cửa sổ mặc định `<= 200` dòng kèm số dòng, `phases=[SCOPING, RECON, HYPOTHESIS, VERIFY]`).
  - `search_code` (`readOnlyHint=True`, dùng `rg` nếu có và fallback Python thuần, giới hạn `max_matches`).
  - `find_symbol` (`readOnlyHint=True`, trích định nghĩa contract/function/modifier/state var + tham chiếu trong workspace).
  - `write_poc` (`readOnlyHint=False`, chỉ cho phép ghi nguyên tử vào `test/veriagent_poc/PoC_<safe_id>.t.sol`, cấm ghi ra `src/` hoặc vượt `roots`).
  - **Unit & MCP test:** `tests/mcp_servers/test_fs_server.py` — test trực tiếp và qua `McpClientHub` (`stdio`): `initialize -> tools/list -> tools/call`, chặn path traversal qua `roots`, chặn `write_poc` vượt `test/veriagent_poc/`, kiểm tra `search_code` và `find_symbol` trên `Vault.sol`.

### 3.2 — `w3goaudit` MCP Server
- [ ] Tạo `veriagent/mcp_servers/w3goaudit_server.py` với 3 tool (`run_scan`, `query_findings`, `get_auth_and_workflows`, `readOnlyHint=True`, `capability=static/structure`, `stage=1/2`): chuẩn hóa `data/findings.json`, `data/authorization.json`, `data/workflows.json`; lọc theo `target_location`; offload JSON lớn sang resource URI + `sha256`; trả `not_applicable` cho tệp ngoài `.sol`.
  - **Unit & MCP test:** `tests/mcp_servers/test_w3goaudit_server.py` — mock đầu ra `w3goaudit` CLI + test `tools/list`/`tools/call` qua `McpClientHub`.

### 3.3 — `ocr` MCP Server
- [ ] Tạo `veriagent/mcp_servers/ocr_server.py` với tool `run_scan` (`readOnlyHint=True`, `phases=[RECON, HYPOTHESIS, VERIFY]`, `capability=static`, `stage=2`): gọi binary `ocr` nếu có hoặc chạy bộ rule YAML/regex tích hợp cho anti-pattern Solidity (`ecrecover` replay, `tx.origin`, `delegatecall` untrusted, ERC4626 inflation, `approve` race), lọc theo `target_location`, offload kết quả lớn sang resource URI.
  - **Unit & MCP test:** `tests/mcp_servers/test_ocr_server.py` — kiểm tra phát hiện anti-pattern, lọc theo vị trí giả thuyết, `not_applicable`, và chạy qua `McpClientHub`.

### 3.4 — `onchain` MCP Server (Read-Only Anvil Fork)
- [ ] Tạo `veriagent/mcp_servers/onchain_server.py` với 2 tool (`anvil_fork_call`, `read_storage`, `readOnlyHint=True`, `phases=[VERIFY]`, `capability=onchain`, `stage=4`): chỉ cho phép truy vấn đọc (`cast call`, `cast storage`) qua local `anvil --fork-url`; trả `status="not_applicable"` khi thiếu `OnchainTarget`/địa chỉ hợp đồng; tuyệt đối không gửi giao dịch thay đổi trạng thái lên mạng thật.
  - **Unit & MCP test:** `tests/mcp_servers/test_onchain_server.py` — kiểm tra `not_applicable` khi thiếu target, validate địa chỉ `0x...`, mock `anvil`/`cast`, và test qua `McpClientHub`.

### 3.5 — Plugin Mẫu `plugins/template_mcp_server/` & `echidna` (D14)
- [ ] Tạo `plugins/template_mcp_server/` gồm:
  - `README.md` (đặc tả schema `_meta.veriagent` và hướng dẫn 1 dòng vào `mcp_servers.json`).
  - `template_server.py` (skeleton MCP server mẫu dùng `MCPServer`).
  - `echidna_server.py` (`run_echidna`, `phases=[VERIFY]`, `capability=fuzz`, `stage=3`, ép `FOUNDRY_FFI=false`, trả `not_applicable` khi không có property `echidna_*`, offload corpus/counterexample sang resource URI).
  - **Unit & Open-Closed test:** `tests/plugins/test_echidna_plugin.py` — bật `echidna` trong cấu hình tạm truyền vào `McpClientHub` và xác nhận `tools/list` + `tools/call` hoạt động với **0 dòng sửa đổi trong `veriagent/core/`**.

## Validation

- [ ] Chạy toàn bộ test suite: `.\.venv\Scripts\python.exe -m pytest -v`
- [ ] Chạy lint & format: `.\.venv\Scripts\ruff.exe check veriagent tests plugins` và `.\.venv\Scripts\ruff.exe format --check veriagent tests plugins`
- [ ] Kiểm chứng Open-Closed: không có tên tool nào được hard-code trong `veriagent/core/`.


---

# Plan — Giai đoạn 3 (ADR Bước 4): Storage (`project_store.sqlite`) & Observability (`trace.jsonl`)

**Approach:** Cài đặt lớp lưu trữ bền vững liên phiên bằng SQLite (`veriagent/memory/project_store.py`) với đủ 7 bảng quan hệ (ADR D6, D11) cùng bộ ghi nhật ký sự kiện JSONL (`veriagent/memory/trace_logger.py`, ADR D13) làm nền tảng trực tiếp cho `AgentCore` (Bước 5) và `veriagent/eval/` (Bước 6).

## Scope

- **In:**
  - `veriagent/memory/__init__.py`
  - `veriagent/memory/project_store.py`: 7 bảng SQLite (`projects`, `files`, `hypotheses`, `findings`, `evidence`, `tool_runs`, `hypothesis_evidence`), sinh ULID hệ thống, băm `sha256` phát hiện thay đổi `.sol` để đánh dấu `STALE` và giữ nguyên tệp không đổi, cache đọc theo `(server.tool, args_hash, workspace_epoch)` + đếm lặp kẹt, và xuất snapshot JSON nguyên tử (`temp-file` + `os.replace`).
  - `veriagent/memory/trace_logger.py`: ghi `trace.jsonl` cho mọi lời gọi LLM (model, `temperature=0.0`, `prompt_hash`, token, cost, latency) và MCP call (`server.tool`, version, `args_hash`, status, `resource_uri`) kèm hàm tổng hợp chi phí/token.
  - Unit tests: `tests/memory/test_project_store.py`, `tests/memory/test_trace_logger.py`.
- **Out:**
  - `AgentCore` (`Orchestrator`, `CoverageGate`, `ContextManager`, `Planner`, `AgentLoop`) — ADR Bước 5.
  - `ReportGenerator` & `veriagent/eval/` — ADR Bước 6.

## Action Items

- [x] Tạo `veriagent/memory/project_store.py`: khởi tạo schema 7 bảng (`PRAGMA foreign_keys = ON`, WAL mode), CRUD có kiểm soát chuyển trạng thái `HypothesisStatus`, `sync_project_files()` băm `sha256` và đánh dấu `STALE`, `lookup_cache()` / `count_duplicate_calls()` theo `(server.tool, args_hash, workspace_epoch)`, `get_prior_findings_summary()` cho tầng `L5`, và `write_session_snapshot()` nguyên tử.
  - **Unit test:** `tests/memory/test_project_store.py` — kiểm tra đủ 7 bảng, liên kết N–N `hypothesis_evidence`, kịch bản **Phiên 1 → sửa 1 tệp `.sol` → Phiên 2** (giả thuyết trên tệp đổi chuyển `STALE`, tệp không đổi giữ nguyên), cache hit/miss theo `workspace_epoch`, phát hiện lặp `>= 2`, và ghi snapshot JSON nguyên tử.
- [x] Tạo `veriagent/memory/trace_logger.py`: ghi sự kiện `llm_call` và `mcp_call` vào `trace.jsonl`, hỗ trợ `read_events()` và `summarize_trace()`.
  - **Unit test:** `tests/memory/test_trace_logger.py` — kiểm tra định dạng JSONL, đủ trường D13, và tổng hợp chính xác token/chi phí/độ trễ.

## Validation

- [x] Chạy unit test mới: `.\.venv\Scripts\python.exe -m pytest tests/memory -v`
- [x] Chạy toàn bộ suite + lint/format: `.\.venv\Scripts\python.exe -m pytest -v`, `.\.venv\Scripts\ruff.exe check veriagent tests`, `.\.venv\Scripts\ruff.exe format --check veriagent tests`


---

# Plan — Giai đoạn 4 (ADR Bước 5A): Deterministic AgentCore

**Approach:** Cài đặt phần lõi điều phối tất định (chưa tích hợp LLM provider) gồm `CoverageGate`, `VerdictEngine`, `Orchestrator`, `ContextManager` và bộ prompt tĩnh `L0–L3` trong `veriagent/prompts/`, tuân thủ tuyệt đối nguyên tắc **không hard-code bất kỳ tên công cụ hay server nào trong `veriagent/core/`**, không gọi `subprocess` trong core, và mã nguồn nắm quyền kết luận `L1/L2/L3` + `CONFIRMED`/`REJECTED`/`UNVERIFIED`.

## Scope

- **In:**
  - `veriagent/core/coverage_gate.py`: Verification Matrix động từ `IToolCatalog.list_tools(VERIFY)`, kiểm tra giao điểm `target_location`, ép thứ tự `stage`, kiểm tra cổng hoàn tất `RECON`.
  - `veriagent/core/verdict_engine.py`: tính toán `verification_level` (`L1`/`L2`/`L3`) và phán quyết cuối (`CONFIRMED`/`REJECTED`/`UNVERIFIED`) + dựng `AuditFinding` có ma trận severity.
  - `veriagent/core/orchestrator.py`: điều phối `IMcpHub`, cache `readOnlyHint=true` theo `(server.tool, args_hash, workspace_epoch)`, phát hiện lặp kẹt (`>= 2`), ghi `ToolRun` vào `ProjectStore` và `trace.jsonl`.
  - `veriagent/prompts/l0_role_rules.md`, `l1_methodology.md`, `l2_checklists.md`, `l3_evidence_triage.md`.
  - `veriagent/core/context_manager.py`: lắp ráp `L0–L5` (`L4` động từ `IToolCatalog` + chỉ 2 meta-tools nội bộ, `L5` từ `ProjectStore`) và nén ngân sách `30k–40k` tokens.
  - Unit tests: `tests/core/test_no_hardcoded_tools.py`, `test_coverage_gate.py`, `test_verdict_engine.py`, `test_orchestrator.py`, `test_context_manager.py`.
- **Out:**
  - `LLMClient` provider integration, `Planner`, `AgentLoop`, `ModeController`/REPL (Bước 5B).
  - `ReportGenerator` & `veriagent/eval/` (Bước 6).

## Action Items

- [x] Tạo `veriagent/core/coverage_gate.py` & `tests/core/test_coverage_gate.py`.
- [x] Tạo `veriagent/core/verdict_engine.py` & `tests/core/test_verdict_engine.py`.
- [x] Tạo `veriagent/core/orchestrator.py` & `tests/core/test_orchestrator.py`.
- [x] Tạo `veriagent/prompts/l0_role_rules.md`, `l1_methodology.md`, `l2_checklists.md`, `l3_evidence_triage.md`, `veriagent/core/context_manager.py` & `tests/core/test_context_manager.py`.
- [x] Tạo `tests/core/test_no_hardcoded_tools.py`, export qua `veriagent/core/__init__.py` và cập nhật `AGENTS.md`.

## Validation

- [x] Chạy `.\.venv\Scripts\ruff.exe check veriagent tests` và `.\.venv\Scripts\ruff.exe format --check veriagent tests`.
- [x] Chạy `.\.venv\Scripts\python.exe -m pytest tests/core -v` và `.\.venv\Scripts\python.exe -m pytest -v`.


---

# Plan — Giai đoạn 5 (ADR Bước 5B): LLM Provider, Planner, AgentLoop & REPL/CLI

**Approach:** Hoàn thiện lõi `AgentCore` bằng cách tích hợp `LLMClient` (`IReasoning` hỗ trợ native tool-calling cho OpenAI-compatible và Anthropic qua `httpx2`, ghim `model_id`, `temperature=0.0`, retry `429`/`5xx`, ghi `TraceLogger`), `Planner` (`IPlanning -> PlannerOutput`), `AgentLoop` (`IAuditControl` với vòng lặp `plan–act–observe–reflect`, `Reflect` rule-based, ép `CoverageGate` & `VerdictEngine`), và `ModeController` + giao diện REPL/CLI (`AutonomousPolicy`, `ReplApprovalPolicy`, lệnh `/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`).

## Scope

- **In:**
  - `veriagent/llm/__init__.py`, `veriagent/llm/client.py`: `LlmConfig`, `LlmClientError`, `LLMClient`.
  - `veriagent/core/planner.py`: `Planner` (không hard-code tool, giới hạn `<= 3` bước ở `HYPOTHESIS`/`VERIFY`, xử lý 2 meta-tool nội bộ + `user_instruction`).
  - `veriagent/core/agent_loop.py`: `AgentLoop`, `TurnOutcome` (không hard-code tool, code quyết định chuyển pha, `Reflect` rule-based, ép `CoverageGate` + `VerdictEngine`, kiểm soát `BudgetConfig`).
  - `veriagent/cli/__init__.py`, `policies.py`, `mode_controller.py`, `main.py`: `AutonomousPolicy`, `ReplApprovalPolicy`, `ModeController`, REPL commands, CLI entrypoint.
  - Tests: `tests/llm/test_llm_client.py`, `tests/core/test_planner.py`, `tests/cli/test_mode_controller_repl.py`, `tests/integration/test_agent_loop_e2e.py`.
- **Out:**
  - `ReportGenerator` JSON/Markdown exporter & `veriagent/eval/` (ADR Bước 6).

## Action Items

- [x] Tạo `veriagent/llm/client.py` & `tests/llm/test_llm_client.py` (test `MockTransport` OpenAI/Anthropic, retry 429/503, context overflow, `TraceLogger`).
- [x] Tạo `veriagent/core/planner.py` & `tests/core/test_planner.py` (kiểm tra `PlannerOutput`, `<= 3` bước, 2 meta-tools, retry khi invalid, `user_instruction`).
- [x] Tạo `veriagent/core/agent_loop.py` & `tests/integration/test_agent_loop_e2e.py` (test toàn luồng `SCOPING -> RECON -> HYPOTHESIS -> VERIFY -> REPORT`, chặn chuyển pha khi thiếu tool `RECON`, kiểm soát `BudgetConfig`).
- [x] Tạo `veriagent/cli/` (`policies.py`, `mode_controller.py`, `main.py`) & `tests/cli/test_mode_controller_repl.py` (test REPL commands `/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`, và luồng `DENIED` re-plan).
- [x] Cập nhật `veriagent/core/__init__.py` và `AGENTS.md`, xác nhận `tests/core/test_no_hardcoded_tools.py` tiếp tục pass.

## Validation

- [x] Chạy `.\.venv\Scripts\ruff.exe check veriagent tests` và `.\.venv\Scripts\ruff.exe format --check veriagent tests`.
- [x] Chạy `.\.venv\Scripts\python.exe -m pytest tests/llm tests/core tests/cli tests/integration/test_agent_loop_e2e.py -v` và `.\.venv\Scripts\python.exe -m pytest -v`.

---

# Plan — Giai đoạn 6 (ADR Bước 6): ReportGenerator & Evaluation Harness

Triển khai lớp xuất báo cáo kiểm toán (`IAuditReport`) tích hợp telemetry từ `trace.jsonl`, nối vào CLI `veriagent audit`, và xây dựng bộ khung đánh giá thực nghiệm (`veriagent/eval/`) gồm datasets loader, matching engine, 2 baseline (`chat_only`, `manual_tools`), và `metrics.py` hỗ trợ `N >= 3` runs (`mean ± std`) cùng ablation flags.

## Scope & Files

- **Tạo mới:**
  - `veriagent/report/__init__.py` & `veriagent/report/generator.py` (`ReportGenerator` thực thi `IAuditReport`)
  - `veriagent/eval/__init__.py`
  - `veriagent/eval/datasets/__init__.py`, `veriagent/eval/datasets/schemas.py`, `veriagent/eval/datasets/loaders.py`
  - `veriagent/eval/matcher.py`
  - `veriagent/eval/baselines/__init__.py`, `veriagent/eval/baselines/chat_only.py`, `veriagent/eval/baselines/manual_tools.py`
  - `veriagent/eval/metrics.py`
  - `tests/report/test_report_generator.py`
  - `tests/eval/test_datasets_and_matcher.py`
  - `tests/eval/test_baselines_and_metrics.py`
- **Cập nhật:**
  - `veriagent/cli/main.py` (thêm `--report-dir`, `--report-formats`, xuất báo cáo cuối `_run_audit_async`)
  - `AGENTS.md` (cập nhật Repository Map và focused test commands cho `report/` và `eval/`)

## Action Items

- [x] Cài đặt `veriagent/report/generator.py` (`ReportGenerator` implements `IAuditReport`): xuất Markdown + JSON nguyên tử (`tempfile` + `os.replace`), đối chiếu chéo `AuditFinding` vs `Evidence`, hiển thị `verification_level` (`L1`/`L2`/`L3`), và nhúng thống kê chi phí/token từ `trace.jsonl`.
- [x] Nối `ReportGenerator` vào `veriagent/cli/main.py` (`--report-dir`, `--report-formats`).
- [x] Cài đặt `veriagent/eval/datasets/` (ground-truth schema + loader chuẩn hóa cho SmartBugs-curated & Damn Vulnerable DeFi) và `veriagent/eval/matcher.py` (1-to-1 greedy matching theo `function` > `line_range` > `file_contract`).
- [x] Cài đặt `veriagent/eval/baselines/chat_only.py` (`IReasoning` với `tools=[]`), `veriagent/eval/baselines/manual_tools.py` (khám phá động `STATIC`/`FUZZ` qua `IMcpHub.list_tools()`), và `veriagent/eval/metrics.py` (`N >= 3` runs, `mean ± std`, ablation flags `disable_coverage_gate`, `disable_poc_verification`).
- [x] Viết đầy đủ unit test trong `tests/report/` và `tests/eval/`, cập nhật `AGENTS.md`.

## Validation (Giai đoạn 6)

- [x] Chạy `.\.venv\Scripts\ruff.exe check veriagent tests` và `.\.venv\Scripts\ruff.exe format --check veriagent tests`.
- [x] Chạy `.\.venv\Scripts\python.exe -m pytest tests/report tests/eval -v` và toàn bộ `.\.venv\Scripts\python.exe -m pytest -v`.
