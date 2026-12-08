# Architecture Decision Records (ADR v2) — VeriAgent

- **Status:** ACCEPTED
- **Date:** 2026-11-28
- **Scope:** Kiến trúc tổng thể, AgentCore, hệ thống MCP Tool, Context/Memory và Evaluation Harness của VeriAgent trước khi triển khai mã nguồn.
- **References:** `topic.md`, `Report/Contents/Chapter3/*.tex`, `diagram/*.xml`

---

## 1. Bối cảnh và Ràng buộc Cứng (Context & Hard Constraints)

Tài liệu này chốt toàn bộ các quyết định kiến trúc từ **D1 đến D14** dựa trên kết quả rà soát thiết kế hệ thống VeriAgent đối chiếu với yêu cầu đề tài (`topic.md`).

### Ràng buộc cứng bắt buộc tuân thủ
1. **Giao tiếp và thực thi công cụ hoàn toàn qua chuẩn MCP:** Toàn bộ công cụ kiểm toán phải được đóng gói thành các MCP Server độc lập, khám phá qua `tools/list` và gọi thực thi qua `tools/call` (JSON-RPC qua stdio), tuyệt đối không gọi hàm adapter Python trực tiếp trong tiến trình lõi.
2. **Kiểm chứng toàn diện bằng mọi công cụ (Full-Tool Verification):** Mọi công cụ thuộc nhóm kiểm chứng đều phải được kích hoạt chạy cho từng giả thuyết lỗ hổng trước khi giả thuyết được phép đóng hoặc kết luận trạng thái cuối cùng.
3. **Mở rộng không sửa lõi (Open-Closed Core):** Việc bổ sung công cụ kiểm toán mới thông qua cấu hình MCP không yêu cầu sửa đổi mã nguồn của `AgentLoop`, `Planner` hay `Orchestrator`.
4. **Nguyên tắc ưu tiên bằng chứng (Evidence-first) & Truy vết tái lập:** Mọi kết luận lỗ hổng và loại trừ cảnh báo giả (`CONFIRMED`, `REJECTED`) đều do mã nguồn kiểm định dựa trên kết quả thực thi công cụ, không phụ thuộc vào tự đánh giá chủ quan của LLM.

---

## 2. Danh mục Quyết định Kiến trúc Đã Chốt (D1 – D14)

### D1 — Kiến trúc MCP Client Hub & Hệ thống MCP Servers
- **Status:** ACCEPTED
- **Quyết định:**
  - Thay thế mô hình `BaseAdapter` in-process và `tools/registry.py` tĩnh bằng **`core/mcp_hub.py` (`McpClientHub`)** đóng vai trò MCP Client quản lý vòng đời tiến trình con (stdio transport), đọc cấu hình từ `mcp_servers.json` và thực hiện chuẩn giao thức `initialize` → `tools/list` → `tools/call`.
  - Tách bộ công cụ thành các MCP Server riêng biệt (sử dụng Python `mcp` SDK — `MCPServer` / FastMCP), đặt tên namespace `server.tool`:
    1. `fs` *(đã triển khai, bật mặc định)*: `list_project`, `read_file`, `search_code`, `find_symbol`, `write_poc`
    2. `slither` *(đã triển khai, bật mặc định)*: `get_ast`, `get_inheritance_graph`, `get_call_graph`, `run_detectors`, `query_findings`
    3. `w3goaudit` *(đã triển khai, bật mặc định)*: `run_scan`, `query_findings`, `get_auth_and_workflows`
    4. `ocr` *(dự kiến, `enabled: false`)*: `run_scan`
    5. `foundry` *(đã triển khai, bật mặc định)*: `compile_project`, `run_test`, `run_fuzz_invariant`, `get_storage_layout`
    6. `onchain` *(dự kiến, `enabled: false`)*: `anvil_fork_call`, `read_storage`
    7. `echidna` *(plugin mở rộng chuẩn, dự kiến, `enabled: false`)*: `run_echidna`
  - **Cơ chế chịu lỗi & luồng dữ liệu MCP:**
    - Khởi động lười (lazy-start), health-check khi `initialize`, tự động restart tối đa 2 lần nếu server crash; nếu vẫn lỗi thì ghi nhận `ToolRun(status="ERROR")` để không treo phiên.
    - Áp dụng timeout phía client theo metadata `_meta.veriagent.timeout_s`; quá hạn sẽ gửi `notifications/cancelled` và hủy process group.
    - Với output lớn (JSON thô, execution trace `-vvvv`), server trả `structuredContent` tóm tắt kèm **resource URI** (`veriagent://runs/<id>/...`) và mã băm `sha256`.
    - Phân tách rõ lỗi nghiệp vụ (`CallToolResult.isError = true`, cho phép LLM tự sửa như lỗi compile PoC) và lỗi hạ tầng JSON-RPC/transport.
- **Giải quyết:** G1, M1, M2, M3, M5, M6, M7.

---

### D2 — Verification Matrix động & Coverage Gate
- **Status:** ACCEPTED
- **Quyết định:**
  - Loại bỏ danh sách công cụ hard-code theo pha trong `AgentLoop`. Mỗi MCP tool khai báo ngữ nghĩa điều phối qua `annotations` (`readOnlyHint`, `destructiveHint`) và `_meta.veriagent`:
    - `phases`: danh sách pha được phép dùng (`SCOPING`, `RECON`, `HYPOTHESIS`, `VERIFY`).
    - `capability`: nhóm năng lực (`structure`, `static`, `dynamic`, `fuzz`, `onchain`).
    - `stage`: thứ tự phụ thuộc trong chu trình kiểm chứng (`1: structure` → `2: static` → `3: dynamic/fuzz` → `4: onchain`).
    - `timeout_s`: thời gian chạy tối đa.
  - **Hai tầng thực thi để kiểm soát chi phí:**
    1. *Project-level run:* Quét toàn bộ dự án một lần ở `RECON`, lưu cache theo `(tool, args_hash, workspace_epoch)`.
    2. *Hypothesis-level run:* Ở `VERIFY`, gọi các tool truy vấn/kiểm chứng qua MCP gắn với vị trí mục tiêu của giả thuyết.
  - **Coverage Gate (`ICoverageGate`):** Một giả thuyết chỉ được phép chuyển sang bước kết luận khi **mọi công cụ thuộc các nhóm kiểm chứng** đều có bản ghi `ToolRun` hợp lệ gắn với `hypothesis_id`:
    - Tham số vị trí/mục tiêu của lần gọi phải giao với `hypothesis.target_location` (chống gọi đối phó với tham số rỗng/vô nghĩa).
    - Trạng thái `ToolRun` đạt `ok`, `not_applicable` (do chính MCP server trả về kèm lý do kỹ thuật, không do LLM tự bỏ qua), hoặc `failed` sau khi đã hết số lần thử lại.
  - Code cưỡng chế thứ tự `stage` trong Verification Matrix; LLM chịu trách nhiệm sinh tham số gọi và kịch bản kiểm thử.
- **Giải quyết:** G2, G3, A1, A2, A3, A4.

---

### D3 — Phân cấp Bằng chứng (`verification_level`), PoC Lint & Quyền Kết luận
- **Status:** ACCEPTED
- **Quyết định:**
  - Bổ sung thuộc tính `verification_level` được **tính toán tất định bởi mã nguồn** từ tập `ToolRun` và `Evidence`:
    - **L3 (`Reproduced`):** Có bằng chứng thực thi động tái lập được khai thác (`POC_TEST` từ Foundry hoặc phản ví dụ từ Fuzz/Echidna) đã vượt qua bộ kiểm tra PoC Lint.
    - **L2 (`Traced`):** Có đường gọi khả dĩ từ entry point công khai đến điểm nhạy cảm (`CODE_TRACE`) kết hợp phân tích chốt chặn phân quyền/trạng thái xác nhận không bị chặn.
    - **L1 (`Rule-matched`):** Có ít nhất một quy tắc/cảnh báo tĩnh khớp trực tiếp đúng vị trí mã nguồn sau bước đối chiếu.
  - **PoC Lint (chạy trong `foundry` MCP server trước và sau `forge test`):**
    - Cấm sử dụng các cheatcode làm sai lệch mô hình đe dọa: `vm.store`, `vm.etch`, `vm.ffi`, hoặc `vm.prank` / `vm.startPrank` mạo danh địa chỉ đặc quyền đã biết (`owner`, `admin`, `governance`) trừ khi chính việc chiếm quyền đó được thực hiện qua giao dịch hợp lệ trước đó.
    - Bắt buộc có lời gọi thực tế tới hàm của hợp đồng mục tiêu và câu lệnh `assert*` kiểm tra sự thay đổi trạng thái hoặc số dư của hợp đồng mục tiêu.
  - **Quy tắc chuyển trạng thái kết luận (do code thực thi, LLM không được ghi trực tiếp `finding_updates`):**
    - `CONFIRMED`: Đạt **L3**, hoặc đạt đồng thời **L2 + L1 từ tối thiểu 2 công cụ độc lập** (ghi rõ `verification_level` trong báo cáo).
    - `REJECTED`: Đã hoàn thành Coverage Gate **và** có ít nhất một `ToolRun` chứng minh cơ chế bảo vệ hợp lệ (execution trace revert đúng tại guard/modifier đã định danh, `w3goaudit` xác nhận hàm được bảo vệ chặt, hoặc phân tích luồng gọi chứng minh không thể tiếp cận).
    - `UNVERIFIED`: Các trường hợp còn lại (chạm giới hạn ngân sách, lỗi môi trường biên dịch không thể khắc phục, hoặc bằng chứng chưa đủ ngưỡng).
- **Giải quyết:** G8, A6, và điểm mù PoC gian lận / LLM tự Confirm.

---

### D4 — Mô hình Vòng lặp Điều phối của AgentCore
- **Status:** ACCEPTED
- **Quyết định:**
  - Giữ **LLM làm trung tâm suy luận xuyên suốt mọi giai đoạn** (`SCOPING`, `RECON`, `HYPOTHESIS`, `VERIFY`, `REPORT`) đúng mô hình tác nhân tự trinh sát và kiểm chứng.
  - **Kiểm soát chuyển pha bởi mã nguồn (Code-governed Phase Gate):**
    - Tại `SCOPING` và `RECON`, LLM chủ động chọn công cụ và tham số, nhưng cổng chuyển pha bắt buộc toàn bộ công cụ có `phase ∋ RECON` phải hoàn tất lượt chạy mức dự án trước khi sang `HYPOTHESIS`.
    - Tại `HYPOTHESIS` và `VERIFY`, mỗi kế hoạch (`AuditPlan`) giới hạn tối đa **≤ 3 bước**; bắt buộc lập lại kế hoạch (**re-plan**) ngay sau bất kỳ công cụ nào có side-effect (như `write_poc`) hoặc khi bước thực thi thất bại.
    - Pha **Reflect** được xử lý bằng **tập luật tất định (rule-based)** trong `AgentLoop` (kiểm tra trạng thái thực thi, Coverage Gate, ngân sách, phát hiện lặp kẹt); chỉ gọi LLM khi cần sinh kế hoạch tiếp theo hoặc sửa lỗi.
    - Không quay lùi pha vĩ mô, nhưng cho phép đề xuất bổ sung giả thuyết `OPEN` mới nếu quá trình `VERIFY` phát hiện bề mặt tấn công phát sinh.
- **Giải quyết:** C2, C3, C4 (bản v1) và giữ đúng yêu cầu tác nhân của `topic.md`.

---

### D5 — Tích hợp LLM Provider & Native Tool-Calling
- **Status:** ACCEPTED
- **Quyết định:**
  - Sử dụng cơ chế **native tool-calling** của nhà cung cấp LLM thông qua giao diện `IReasoning`.
  - Danh sách công cụ tầng `L4` được sinh động ở mỗi bước từ kết quả `tools/list` của `McpClientHub` lọc theo `current_phase`, kèm bộ chuẩn hóa JSON Schema tương thích với provider.
  - Cung cấp 2 công cụ điều phối nội bộ (meta-tools xử lý ngay trong `AgentCore`, không đi qua MCP): `propose_hypotheses` và `request_phase_transition`.
  - Cố định `model_id` và `temperature` (mặc định `0.0`) trong cấu hình phiên để tối đa hóa tính ổn định khi thực nghiệm.
- **Giải quyết:** C5, M5, G12.

---

### D6 — Bộ nhớ Phát hiện Tích lũy Liên phiên (Incremental Findings Memory)
- **Status:** ACCEPTED
- **Quyết định:**
  - Bổ sung tầng lưu trữ bền vững cấp dự án tại **`memory/project_store.sqlite`** với các bảng: `projects`, `files(path, sha256)`, `hypotheses`, `findings`, `evidence`, `tool_runs`, và bảng liên kết nhiều-nhiều `hypothesis_evidence`.
  - Khi khởi tạo phiên kiểm toán mới trên dự án đã từng chạy:
    1. Băm lại `sha256` các tệp mã nguồn `.sol` và đối chiếu với bản lưu trước.
    2. Giữ nguyên các phát hiện/giả thuyết thuộc tệp và đồ thị gọi không đổi; đánh dấu **`STALE`** đối với các giả thuyết nằm trên tệp hoặc nhánh phụ thuộc có thay đổi mã nguồn.
    3. Đưa bản tóm tắt phát hiện tích lũy vào tầng ngữ cảnh động `L5` và chỉ yêu cầu chạy lại Coverage Gate cho các giả thuyết `OPEN` mới hoặc `STALE`.
  - Duy trì xuất tệp snapshot JSON theo từng `audit_id` (ghi nguyên tử qua temp-file + rename) để phục vụ lưu vết kiểm toán độc lập.
- **Giải quyết:** G4, D-1, D-3 (v1).

---

### D7 — Quản lý Ngân sách Ngữ cảnh, Token và Chi phí (`BudgetConfig`)
- **Status:** ACCEPTED
- **Quyết định:**
  - Thiết lập ngân sách kích thước cho gói ngữ cảnh `AuditContext` ở ngưỡng **30k – 40k tokens** thông qua bộ đếm token trước mỗi lần gọi LLM; ưu tiên giữ Repo Map, giả thuyết đang xét và kết quả bước gần nhất, tự động cắt gọn lịch sử cũ khi chạm ngưỡng.
  - Bổ sung công cụ `fs.search_code` (ripgrep) và `fs.find_symbol` (tra cứu chỉ mục AST) để truy xuất đúng đoạn mã thay vì đọc tuần tự từng tệp.
  - Chuẩn hóa `BudgetConfig` gồm đầy đủ các tham số:
    - `max_steps`: tổng số bước toàn phiên.
    - `max_steps_per_phase`: giới hạn bước riêng cho từng giai đoạn.
    - `max_duration_s`: tổng thời gian chạy tối đa.
    - `max_tokens` và `max_cost_usd`: trần tiêu thụ token/chi phí LLM.
    - `max_plan_retries`: số lần sinh lại kế hoạch khi sai schema/ràng buộc.
    - `max_poc_repairs = 3`: số vòng tự sửa lỗi biên dịch PoC tối đa cho mỗi giả thuyết.
    - `max_hypotheses_verified`: số giả thuyết tối đa đưa vào kiểm chứng sâu (sắp xếp ưu tiên theo mức độ nghiêm trọng dự kiến; các giả thuyết vượt ngưỡng giữ trạng thái `UNVERIFIED` kèm lý do `BUDGET_EXCEEDED`).
  - **Cache & Stuck Detector:** Duy nhất `Orchestrator` quản lý tra cứu cache (lưu trong `ProjectStore`/`MemoryManager`) theo khóa `(server.tool, args_hash, workspace_epoch)` chỉ áp dụng cho tool `readOnlyHint = true`; `workspace_epoch` tự tăng mỗi khi có thao tác ghi tệp. Nếu phát hiện cùng một lời gọi lặp lại ≥ 2 lần trong cùng epoch, hệ thống kích hoạt cảnh báo kẹt để ép đổi hướng hoặc chuyển bước.
- **Giải quyết:** G5, D-1, D-2, D-6 (v1).

---

### D8 — Module Đánh giá Thực nghiệm (`veriagent/eval/`)
- **Status:** ACCEPTED
- **Quyết định:**
  - Xây dựng package độc lập `veriagent/eval/` phục vụ thực nghiệm định lượng đối chiếu với nhãn chuẩn:
    - `datasets/`: Bộ nạp chuẩn hóa cho **SmartBugs-curated**, **Damn Vulnerable DeFi** và **bộ báo cáo kiểm toán thực tế công bố**, ánh xạ nhãn gốc về taxonomy chuẩn.
    - `baselines/chat_only.py`: Chạy cùng mô hình LLM ở chế độ hỏi-đáp một lượt/không công cụ trên mã nguồn.
    - `baselines/manual_tools.py`: Chạy độc lập bộ công cụ tĩnh/fuzz và gom kết quả thô không qua vòng lặp suy luận/triage của Agent.
    - `matcher.py`: Đối sánh phát hiện tự động theo tổ hợp `(file, function | line_range ± k, vulnerability_category)`.
    - `metrics.py`: Tính toán Precision, Recall, F1-score, tỷ lệ lọc cảnh báo giả, tổng số token, chi phí quy đổi (USD) và thời gian chạy; hỗ trợ chạy lặp `N ≥ 3` lần trên mỗi cấu hình để xuất `mean ± std`, kèm chế độ ablation (tắt Coverage Gate, tắt PoC verification).
- **Giải quyết:** G10, G12.

---

### D9 — Cô lập Sandbox Workspace & Truy vấn On-chain An toàn
- **Status:** ACCEPTED
- **Quyết định:**
  - **Workspace Isolation:** Mọi phiên kiểm toán sao chép mã nguồn mục tiêu sang thư mục làm việc cô lập `.veriagent/workspaces/<audit_id>/` trước khi chạy. Nếu đầu vào là một tệp `.sol` đơn lẻ, hệ thống tự động dựng khung dự án Foundry tối thiểu với `forge-std` được đóng gói sẵn nội bộ (offline-ready) và bật hỗ trợ đa phiên bản trình biên dịch (`multi-solc` + `vm.deployCode` cho hợp đồng Solidity `0.4.x – 0.8.x`).
  - **Ranh giới bảo mật thực thi:**
    - Truyền danh sách **MCP roots** trỏ đúng vào thư mục workspace cho mọi MCP server; từng server tự xác thực đường dẫn nội bộ.
    - Cưỡng chế biến môi trường và cấu hình `FOUNDRY_FFI=false`, `fs_permissions=[]` khi chạy `forge` và `echidna` để triệt tiêu nguy cơ RCE qua prompt injection trong mã nguồn hợp đồng.
  - **On-chain Inspection (`OnchainTarget`):** Bổ sung cấu trúc tùy chọn `OnchainTarget{chain_id, address, rpc_url, fork_block}` vào `AuditTaskRequest`. Server `onchain` chỉ khởi chạy bản fork cục bộ qua `anvil --fork-url ... --fork-block-number ...` và chỉ cho phép truy vấn đọc (`cast call`, `cast storage`). Nếu phiên không cấu hình `OnchainTarget`, server trả về `not_applicable`.
- **Giải quyết:** G7, B1–B4 (v1), M4, A5, E1.

---

### D10 — Chuẩn hóa Hợp đồng Giao diện (Module Interfaces) & Sơ đồ Kiến trúc
- **Status:** ACCEPTED
- **Quyết định:**
  - Cập nhật chữ ký các giao diện trong `veriagent/core/interfaces.py` để khép kín luồng dữ liệu và loại bỏ phụ thuộc vòng:
    - `IPlanning.create_plan(request: PlanningRequest) -> PlannerOutput` (chứa `plan`, `hypothesis_proposals`, `transition_hint`).
    - Tách cơ chế phê duyệt thành `IApprovalPolicy.approve(step: PlanStep, tool_spec: ToolSpec) -> ApprovalDecision` (`APPROVED`, `DENIED(feedback)`) tiêm (inject) vào `AgentLoop` cho hai chiến lược `AutonomousPolicy` và `ReplApprovalPolicy`.
    - Bổ sung `IToolCatalog.list_tools(phase: AuditPhase) -> List[ToolSpec]` nối từ `Planner` tới `McpClientHub`.
    - Bổ sung `ICoverageGate.check(hypothesis_id: str) -> CoverageReport`.
  - Chỉnh sửa sơ đồ thành phần (`diagram/agent_core.xml` và `system_component.xml`): đảo lại đúng chiều cung cấp/yêu cầu của `IAuditReport` (`ReportGenerator` cung cấp, `AgentLoop`/Application gọi), bổ sung kết nối `Planner → IToolCatalog` và `Orchestrator → ProjectStore`.
- **Giải quyết:** C1, C6, C8 (v1).

---

### D11 — Mô hình Dữ liệu Chuẩn hóa & Máy trạng thái Giả thuyết
- **Status:** ACCEPTED
- **Quyết định:**
  - **Sinh định danh hệ thống:** Toàn bộ khóa định danh (`audit_id`, `hypothesis_id`, `evidence_id`, `run_id`, `finding_id`, `step_id`) do hệ thống sinh tự động (ULID/UUID rút gọn có tiền tố); LLM chỉ tham chiếu lại các ID đã cấp.
  - **Taxonomy cố định:** Trường `vulnerability_type` sử dụng `Enum` chuẩn hóa (ánh xạ sang mã chuẩn `SWC`, `OWASP Smart Contract Top 10`, `DASP10`). Mức độ nghiêm trọng (`severity`) được tính bằng tra bảng ma trận `Impact × Likelihood` trong code.
  - **Thực thể `ToolRun` & Liên kết N–N:** Lưu trữ đầy đủ `ToolRun{run_id, server, tool, tool_version, args_hash, workspace_epoch, hypothesis_id?, status, resource_uri, sha256, duration_ms}`; tách quan hệ giữa `VulnerabilityHypothesis` và `Evidence` thành bảng liên kết nhiều-nhiều (`hypothesis_evidence`).
  - **Máy trạng thái `HypothesisStatus`:** Thống nhất tập trạng thái `{OPEN, IN_PROGRESS, STALE, CONFIRMED, REJECTED, UNVERIFIED}` kèm hàm kiểm tra chuyển trạng thái hợp lệ (`validate_hypothesis_transition`) trong code.
- **Giải quyết:** A4, A5, D-4, D-5 (v1).

---

### D12 — Giao thức Điều khiển Tương tác Chế độ REPL
- **Status:** ACCEPTED
- **Quyết định:**
  - Mở rộng `PlanningRequest` thêm trường `user_instruction: Optional[str]`.
  - Hỗ trợ tập lệnh điều hướng trực tiếp cho kiểm toán viên trong chế độ REPL: `/scope`, `/hypo list|add`, `/verify <hypothesis_id>`, `/run <server.tool> <json_args>`, `/status`, `/report`.
  - Mọi lệnh `/run` thủ công của người dùng đều đi qua `Orchestrator` → `McpClientHub` để được chuẩn hóa và ghi nhận vào `ToolRun` / `CoverageGate`.
  - Khi người dùng từ chối một bước có tác dụng phụ ở cổng xác nhận (`DENIED` kèm lý do), phản hồi được chuyển thẳng vào `execution_feedback` để `Planner` điều chỉnh kế hoạch thay vì dừng đột ngột phiên kiểm toán.
- **Giải quyết:** G9, C6.

---

### D13 — Khả năng Quan sát & Lưu vết Thực thi (`Observability`)
- **Status:** ACCEPTED
- **Quyết định:**
  - Ghi nhật ký sự kiện có cấu trúc theo dòng thời gian tại `workspaces/<audit_id>/trace.jsonl` cho mọi lời gọi LLM (hash prompt, model, temperature, input/output tokens, chi phí ước tính, độ trễ) và mọi lời gọi MCP tool (`server.tool`, phiên bản server/binary, `args_hash`, `status`, thời gian thực thi, `resource_uri`).
  - Sử dụng trực tiếp `trace.jsonl` làm nguồn dữ liệu đầu vào cho bộ tính toán chi phí và thống kê thực nghiệm của `veriagent/eval/` (D8) cũng như kiểm chứng truy xuất nguồn gốc (NFR2).
- **Giải quyết:** G12, E2, NFR2.

---

### D14 — Bộ Khung Plugin Mẫu Chuẩn MCP (`Template Plugin`)
- **Status:** ACCEPTED
- **Quyết định:**
  - Cung cấp thư mục bàn giao `plugins/template_mcp_server/` cài đặt mẫu một MCP server hoàn chỉnh bằng FastMCP, kèm tài liệu đặc tả chuẩn khai báo `_meta.veriagent` (`phases`, `capability`, `stage`, `timeout_s`) và hướng dẫn tích hợp một dòng vào `mcp_servers.json`.
  - Hiện thực hóa công cụ kiểm thử bất biến **`echidna`** làm plugin đối chiếu mẫu để chứng minh trọn vẹn khả năng mở rộng bộ công cụ kiểm toán mà không sửa đổi bất kỳ dòng mã nào trong `veriagent/core/`.
- **Giải quyết:** G6, G11, NFR3.

---

## 3. Sơ đồ Luồng Thực thi Kiến trúc Đã Chốt

```mermaid
flowchart TD
    A["AuditTaskRequest + OnchainTarget (optional)"] --> PS["Nạp Project Findings Store (SQLite) & Đối chiếu File Hash — D6"]
    PS --> W["Khởi tạo Sandbox Workspace Copy / Scaffold Multi-solc — D9"]
    W --> HUB["MCP Client Hub: initialize + tools/list + Nạp Metadata — D1, D2"]
    HUB --> R["SCOPING & RECON: LLM điều phối, Phase Gate bắt buộc chạy đủ tool RECON — D4"]
    R --> H["HYPOTHESIS: LLM đề xuất giả thuyết qua meta-tool (ULID sinh bởi hệ thống) — D5, D11"]
    H --> Q{"Còn giả thuyết OPEN/STALE & Còn Budget? — D7"}
    Q -- "Có" --> P["Planner: Lập kế hoạch <= 3 bước theo thứ tự stage của Verification Matrix — D2, D4"]
    P --> G["IApprovalPolicy (Autonomous / REPL Commands & Gate) — D10, D12"]
    G --> O["Orchestrator -> MCP tools/call (Timeout, Sandbox Roots, Epoch Cache) — D1, D7, D9"]
    O --> TR["Lưu ToolRun + Evidence + Resource URI + Ghi trace.jsonl — D11, D13"]
    TR --> CG{"ICoverageGate: Mọi tool kiểm chứng đã chạy hợp lệ? — D2"}
    CG -- "Chưa đủ" --> P
    CG -- "Đã đủ" --> J["PoC Lint & Code tính verification_level (L1/L2/L3) -> CONFIRMED / REJECTED / UNVERIFIED — D3"]
    J --> Q
    Q -- "Không" --> RP["REPORT: Xuất JSON/Markdown + Đồng bộ Project Findings Store — D6, D8"]
```

---

## 4. Lộ trình Triển khai Tiếp theo (Implementation Sequence)

Với trạng thái **ACCEPTED** cho toàn bộ D1–D14, thứ tự triển khai kỹ thuật để tránh phụ thuộc ngược như sau:

1. **Bước 1 — Schemas & Contracts:** Cài đặt `veriagent/schemas/` (theo D11, D7) và `veriagent/core/interfaces.py` (theo D10).
2. **Bước 2 — Walking Skeleton MCP & Spike Kiểm chứng:** Cài đặt `McpClientHub` (D1) cùng 2 MCP server nền tảng (`slither`, `foundry` kèm PoC Lint theo D3, D9) để xác nhận thời gian chạy và hiệu chỉnh ngưỡng timeout/token.
3. **Bước 3 — Toàn bộ MCP Servers & Plugin Mẫu:** Hoàn thiện các MCP server còn lại (`fs`, `w3goaudit`, `ocr`, `onchain`) và plugin mẫu `echidna` (D14).
4. **Bước 4 — Storage & Observability:** Cài đặt `ProjectStore` SQLite (D6) và bộ ghi `trace.jsonl` (D13).
5. **Bước 5 — AgentCore:** Cài đặt `Orchestrator`, `CoverageGate` (D2), `ContextManager`, `Planner` (D5), `AgentLoop` (D4) và `ModeController` / REPL (D12).
6. **Bước 6 — Report & Evaluation Harness:** Cài đặt `ReportGenerator` và `veriagent/eval/` với 2 baselines để chạy thực nghiệm trên SmartBugs, Damn Vulnerable DeFi và báo cáo kiểm toán công bố (D8).

---

## 5. Trạng thái Hiện thực hóa & Đối chiếu Mã nguồn Hiện tại (Implementation Addendum)

Bảng dưới đây đối chiếu trạng thái triển khai thực tế của từng quyết định D1–D14 trong mã nguồn hiện hành (xem chi tiết vận hành tại [`README.md`](../README.md) và [`docs/howtorun.md`](howtorun.md)):

| ADR | Trạng thái | Module thực tế & Tinh chỉnh hiện hành |
| --- | --- | --- |
| **D1** | ✅ Đã triển khai lõi (4/7 servers) | `veriagent/core/mcp_hub.py` (`McpClientHub` có thêm **phase-aware lazy-start** theo `phases` trong `mcp_servers.json`), `veriagent/mcp_servers/{common,fs,slither,w3goaudit,foundry}_server.py`. Còn lại `ocr`, `onchain`, `echidna` đang `enabled: false`. |
| **D2** | ✅ Đã triển khai | `veriagent/core/coverage_gate.py`, `veriagent/core/agent_loop.py`. Bổ sung đối chiếu tĩnh tự động ở `VERIFY` (`_corroborate_hypothesis_static_tools`, 0 LLM calls, tái dùng `cached_resource_uri` từ `RECON`) để luôn gắn `STATIC_ALERT` đa động cơ vào `hypothesis_id`. `tests/core/test_no_hardcoded_tools.py` kiểm chứng 0 hard-code trong `core/`. |
| **D3** | ✅ Đã triển khai | `veriagent/core/verdict_engine.py`, `veriagent/mcp_servers/poc_lint.py`, `veriagent/mcp_servers/foundry_server.py`. Hỗ trợ `foundry.run_test(test_contract_code=..., hypothesis_id=...)` nguyên tử, `verify_guard=true` chứng minh guard (`REJECTED`, chặn nhận nhầm defensive test thành `L3`), và lỗi `NO_TESTS_MATCHED` khi chạy 0 test. |
| **D4** | ✅ Đã triển khai | `veriagent/core/agent_loop.py`. Bổ sung **deterministic `SCOPING` bootstrap** (0 LLM call, tắt bằng `--no-bootstrap-scoping`), tự chuyển `HYPOTHESIS → VERIFY` sau `propose_hypotheses`, và tự đảm bảo chạy đủ static scan trước khi thoát `RECON` khi chạm trần bước. |
| **D5** | ✅ Đã triển khai | `veriagent/core/planner.py`, `veriagent/core/context_manager.py`, `veriagent/llm/client.py`, `veriagent/prompts/l0_role_rules.md`..`l3_evidence_triage.md`. Ép `tool_choice="required"` từ lượt đầu, hỗ trợ `VERIAGENT_FALLBACK_MODELS` (kèm per-model pricing & content-policy fallback) và Anthropic prompt caching (`cache_control`). |
| **D6** | ✅ Đã triển khai | `veriagent/memory/project_store.py` (SQLite 7 bảng, SHA-256 sync, `STALE` + `REVERIFY_AFTER_STALE`, atomic JSON snapshot). |
| **D7** | ✅ Đã triển khai | `veriagent/schemas/budget.py` (`max_tokens=800_000`, `max_duration_s=1800`, `RECON=6`), `veriagent/core/context_manager.py` (`36_000` tokens + phase compaction), `veriagent/core/orchestrator.py` (tách `workspace_epoch` và `poc_epoch` để chỉnh sửa trong `test/veriagent_poc/` không phá cache `src/`, hỗ trợ tái sử dụng cache liên-hypothesis kèm stuck detection tách theo `hypothesis_id`). |
| **D8** | ✅ Đã triển khai (thư viện) | `veriagent/eval/{datasets,baselines,matcher.py,metrics.py}` (`ChatOnlyBaseline`, `ManualToolsBaseline` lọc `RECON` static + `target_path` + location/detector lồng nhau, `N >= 3` `mean ± std`, `AblationConfig`). Chưa có subcommand CLI riêng. |
| **D9** | ✅ Đã triển khai workspace / ⏳ `onchain` | `veriagent/cli/workspace.py` (copy cô lập, auto-scaffold offline với `vendored_copy` / `minimal_offline` gồm `console.sol`/`console2.sol`, content-addressed `.veriagent/build_cache/` hỗ trợ Windows `\\?\`), `FOUNDRY_FFI=false`, `fs_permissions=[]`. `OnchainTarget` đã có schema; `onchain_server.py` chưa triển khai. |
| **D10** | ✅ Đã triển khai | `veriagent/core/interfaces.py` (11 `Protocol` `@runtime_checkable` phi chu trình). |
| **D11** | ✅ Đã triển khai | `veriagent/schemas/{ids,taxonomy,entities,planning,execution}.py`. Bổ sung `VULNERABILITY_DEFAULT_RISK`, `assess_impact_likelihood()`, và `VULNERABILITY_RECOMMENDATION_MAP` / `recommendation_for()` cho cả 15 `VulnerabilityType`. |
| **D12** | ✅ Đã triển khai | `veriagent/cli/mode_controller.py`, `veriagent/cli/policies.py` (`/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`, `/quit`, `/exit`, `[REPL Gate]` hỗ trợ `n: <lý do>`). |
| **D13** | ✅ Đã triển khai | `veriagent/memory/trace_logger.py` (`trace.jsonl`), `veriagent/report/generator.py` (`IAuditReport` Markdown + JSON + telemetry). |
| **D14** | ⏳ Dự kiến | Thư mục `plugins/template_mcp_server/` và plugin mẫu `echidna` chưa tạo (`enabled: false` trong `mcp_servers.json`). |
