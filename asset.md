# Đánh giá Toàn diện Kiến trúc, Hiệu năng, Độ tin cậy và Chi phí Vận hành của VeriAgent

> **Phạm vi rà soát:** Đối chiếu chéo giữa yêu cầu đề tài (`topic.md`), quyết định kiến trúc đã chốt (`docs/ADR-v2-accepted.md`, D1–D14), mã nguồn thực tế trong `veriagent/`, cấu hình `mcp_servers.json` và toàn bộ dữ liệu log thực chạy trong `.veriagent/` (`trace.jsonl`, 9 file `*_report.json` và các PoC sinh tự động).  
> **Nguyên tắc:** Mọi nhận định đều gắn với đường dẫn mã nguồn cụ thể và số liệu đo đạc thực tế; tài liệu này chỉ phân tích và đề xuất lộ trình cải tiến, không thay đổi mã nguồn.

---

## Tóm tắt Điều hành (Executive Summary)

1. **Kiến trúc cốt lõi đi đúng hướng khoa học nhưng tồn tại độ lệch giữa thiết kế và cài đặt:** Tách biệt rạch ròi giữa suy luận LLM và quyết định bằng mã (`McpClientHub`, `CoverageGate`, `VerdictEngine`, `ProjectStore`, `TraceLogger`) bám sát `ADR-v2-accepted.md` và vượt trội so với các hệ thống agent chỉ gọi shell trực tiếp. Tuy nhiên, 4/7 MCP server trong `mcp_servers.json` (`w3goaudit`, `ocr`, `onchain`, `echidna`) chưa có mã nguồn dù 3 trong số đó đang bật `enabled: true`; lớp `ContractContext` trong `ContextManager` chưa từng được nạp dữ liệu khi chạy thực tế.
2. **Nút thắt thời gian tuyệt đối là số vòng gọi LLM tuần tự, KHÔNG phải công cụ phân tích:** Dữ liệu thực chạy cho thấy **80,3% đến 95,6% tổng thời gian hoạt động** nằm ở chờ phản hồi LLM (`22,4–29,8 giây/lượt`, đỉnh `86,5 giây/lượt`), trong khi toàn bộ thực thi `fs` + `slither` + `foundry` chỉ chiếm **4,4%–19,7%**. Pha `VERIFY` chiếm tới **70,8% thời gian** và **64,5% chi phí** do vòng lặp ép re-plan sau mỗi `fs.write_poc`, lỗi làm mất cache `workspace_epoch`, và cơ chế ẩn thông báo lỗi `POC_LINT_FAILED`/`forge test -vvvv`.
3. **Phát hiện lỗ hổng logic nghiêm trọng (False Positive L3) ngay trong báo cáo thực tế:** Trong phiên chạy `2024-07-basin` (`AUD-01M8NXQ13T2C8DAC6ASN52ACDR`), LLM viết một bài kiểm thử *phòng thủ/đảo ngược* (`test_UnprivilegedCallerCannotUpgradeProxy` / `test_UnprivilegedUpgradeIsRejected` sử dụng `vm.expectRevert()` chứng minh giao dịch trái phép bị chặn — tức hợp đồng **an toàn**). Do `poc_lint.py` chưa kiểm tra mẫu khẳng định đảo ngược và `VerdictEngine` chỉ kiểm tra `poc_lint_passed == True && passed == True`, hệ thống đã gán nhầm giả thuyết an toàn này thành **`CONFIRMED (L3, CRITICAL)`**.
4. **Kinh tế token bị chi phối nặng bởi Input tokens (tỷ lệ Input:Output ≈ 17:1 đến 100:1):** Phần cố định mỗi lượt gọi chỉ ~`2.650–3.900` tokens (L0–L3 rất gọn: ~`1.941` tokens), nhưng lịch sử thực thi (`slither.run_detectors` / `get_call_graph` làm vọt input từ `3.071 → 18.102` tokens) kết hợp với số lượt gọi lặp lại trong `VERIFY` đẩy chi phí 1 contract `--scope` trung bình lên `310k–570k` tokens (`$0,68–$1,30` với model tầng `$2/$8`, hoặc `$0,05–$0,10` với model tầng Flash/Mini).
5. **Tiềm năng tối ưu lớn nhất nằm ở 5 hạng mục P0:** Chặn PoC đảo ngược trong `poc_lint.py` + `VerdictEngine`; truyền đủ `violations` & `failure_reason` khi PoC lỗi; tách `epoch` cho `test/veriagent_poc/` khỏi `src/` và không ép LLM tốn thêm 1 lượt chỉ để chạy `foundry.run_test` sau `fs.write_poc`; bổ sung cờ `--max-duration-s`; và gom pha `SCOPING` bán-tất-định. Nhóm P0 dự kiến giảm **45–60% thời gian chạy**, giảm **35–50% token** và loại bỏ hoàn toàn nhóm lỗi False Positive L3 + dừng sớm ở 900s.

---

## 1. Đánh giá lại Kiến trúc VeriAgent

### 1.1. Bảng đối chiếu: `topic.md` ↔ `docs/ADR-v2-accepted.md` ↔ Mã nguồn thực tế (`veriagent/`)

| Trụ cột kiến trúc | Yêu cầu trong `topic.md` | Quyết định chốt (`ADR-v2-accepted.md`) | Hiện trạng mã nguồn (`veriagent/`) | Đánh giá khớp |
| :--- | :--- | :--- | :--- | :--- |
| **Tích hợp công cụ & mở rộng** | Hỗ trợ Slither, Foundry, W3GoAudit, OCR, Echidna; kiến trúc plugin mở rộng dễ dàng | **D1, D2, D14:** 100% MCP `stdio`, `McpClientHub` đọc `mcp_servers.json`, Core không hard-code tên tool, plugin template + Echidna | `McpClientHub` (`core/mcp_hub.py`) chuẩn, Core không hard-code tool. **Nhưng** mới có 3/7 server (`fs`, `slither`, `foundry`); `w3goaudit`, `ocr`, `onchain`, `plugins/template_mcp_server/` (Echidna) chưa cài đặt | **Trung bình (43% công cụ)** |
| **Vòng lặp Agent & Quản trị pha** | Plan-Act-Observe-Reflect theo 5 pha; kiểm soát độ phủ công cụ; chống kẹt | **D2, D4:** Code sở hữu chuyển pha, `CoverageGate` ép chạy đủ ma trận công cụ, `Reflect` rule-based, plan ≤ 3 bước ở HYP/VERIFY | Đã cài đầy đủ `AgentLoop`, `Planner`, `Orchestrator`, `CoverageGate`. Tuy nhiên `CoverageGate.check()` đang có nhánh rút gọn bỏ qua `STRUCTURE/STATIC/FUZZ` ngay khi có 1 PoC L3 (`coverage_gate.py:124-136`) và `check_stage_allowed()` bỏ qua kiểm tra stage nếu dự án đã có ≥ 3 `ToolRun` (`coverage_gate.py:299-304`) | **Tốt (cần vá điều kiện biên)** |
| **Thẩm định bằng chứng & Kết luận** | Evidence-first, mức xác minh L1/L2/L3, PoC trung thực không cheatcode | **D3, D11:** LLM không viết `finding_updates`, `VerdictEngine` quyết định `CONFIRMED`/`REJECTED`/`UNVERIFIED`, PoC Lint bắt buộc | Đã tách hoàn toàn `VerdictEngine` (`core/verdict_engine.py`) và `poc_lint.py`. **Lỗ hổng nghiêm trọng:** Chưa chặn PoC phòng thủ/đảo ngược (`vm.expectRevert()`), và vì chỉ có 1 engine tĩnh (`slither`), nhánh `CONFIRMED (L2 + >=2 static engines)` thực tế không bao giờ kích hoạt được | **Cần sửa gấp (P0)** |
| **Bộ nhớ & Ngữ cảnh (L0–L5)** | Lưu kết quả liên phiên, tái kiểm tra khi sửa code, tối ưu token | **D5, D6, D7:** SQLite 7 bảng (`ProjectStore`), phát hiện `STALE` qua `sha256`, prompt L0–L5 ngân sách `30k–40k` tokens | `ProjectStore` (`memory/project_store.py`) đầy đủ 7 bảng + phát hiện `STALE`. `ContextManager` có L0–L5 + compaction khi đổi pha. **Chưa nối dây:** `ContractContext` (`set_contract_context`) chưa từng được gọi trong runtime (`cli/main.py`/`agent_loop.py`) | **Tốt (thiếu dây nối `ContractContext`)** |
| **Sandbox, Chế độ chạy & Quan sát** | Tự động & tương tác (REPL), cô lập workspace, đo lường khoa học | **D7, D8, D9, D10, D12, D13:** Isolated workspace + auto-scaffold, `FOUNDRY_FFI=false`, REPL `/scope`..`/report`, `trace.jsonl`, eval harness | Đầy đủ `workspace.py`, `ModeController` (REPL), `AutonomousPolicy`, `TraceLogger`, `ReportGenerator`, `veriagent/eval/`. Thiếu cờ CLI `--max-duration-s`; `minimal_offline` forge-std quá tối giản | **Rất tốt** |
| **Giao diện / API (`app/`)** | CLI/REPL là chính; có thể mở rộng web/API | D10 giữ ranh giới acyclic để gắn UI/API sau | Chưa triển khai `app/` (đúng phạm vi tùy chọn trong `AGENTS.md`) | **Phù hợp phạm vi** |

### 1.2. Các điểm thiết kế hợp lý (Cần giữ vững)

1. **Nguyên tắc Open-Closed và phân quyền chặt chẽ giữa LLM và Code (`core/`):** `Planner`, `Orchestrator`, `AgentLoop`, `CoverageGate` không chứa bất kỳ chuỗi hard-code tên công cụ nào. Mọi lọc pha, kiểm tra `readOnlyHint`, nhóm năng lực (`capability`) và thứ tự `stage` đều suy diễn động từ metadata MCP `tools/list`.
2. **Thiết kế prompt tĩnh L0–L3 cực kỳ cô đọng (`veriagent/prompts/`):** Toàn bộ 4 tầng prompt tĩnh chỉ dài **7.763 ký tự (~1.941 tokens)** — rất sạch, ít nhiễu, dễ hưởng lợi từ prompt caching.
3. **Cách ly workspace & tự động scaffold single-file (`cli/workspace.py`):** Sao chép mã nguồn vào `.veriagent/workspaces/<audit_id>/workspace`, ép `FOUNDRY_FFI=false` và `fs_permissions=[]` ở cả cấu hình `foundry.toml` lẫn biến môi trường subprocess (`foundry_server.py`), bảo toàn tuyệt đối thư mục gốc của người dùng.
4. **Hạ tầng quan sát và lưu trữ liên phiên (`ProjectStore` + `TraceLogger`):** SQLite 7 bảng + bảng nối N-N `hypothesis_evidence` + `trace.jsonl` ghi đủ latency, token, cost, model, epoch cho phép tái lập thí nghiệm và truy vết lỗi chính xác như trong bản phân tích này.

### 1.3. Các điểm quá phức tạp (Over-engineering) hoặc lệch thiết kế

1. **Khởi động sớm toàn bộ MCP server phá vỡ thiết kế lazy-start (`core/mcp_hub.py`):** ADR D1 quy định khởi động lười (lazy-start) theo nhu cầu, nhưng ngay lượt đầu tiên của pha `SCOPING`, `ContextManager.build_prompt_layers()` gọi `catalog.list_tools(phase=SCOPING)` → `McpClientHub.list_tools()` khởi tạo **tất cả** server đang `enabled: true` trong `mcp_servers.json` chỉ để lấy danh sách schema! Kết quả là các server chưa dùng (`slither`, hay các server chưa cài `w3goaudit`/`ocr`/`onchain`) lập tức spawn tiến trình con Python hoặc gây lỗi khởi động ngay đầu phiên.
2. **`mcp_servers.json` mặc định không chạy được ngay (broken out-of-the-box):** File `mcp_servers.json` ở thư mục gốc đặt `"enabled": true` cho `w3goaudit`, `ocr`, `onchain` dù các module `veriagent.mcp_servers.{w3goaudit,ocr,onchain}_server` chưa tồn tại. Người dùng phải tự tạo file cấu hình phụ (như `.veriagent/mcp_servers.smoke.json`) mới chạy được.
3. **`ContractContext` được thiết kế công phu nhưng là "mã chết" ở runtime:** `ContextManager` dành nguyên một tầng nén, lọc `code_snippets` theo pha và kiểm tra ngân sách cho `self._contract_context` (`context_manager.py:264-268, 380-388, 450-459`), nhưng không có chỗ nào trong `cli/main.py`, `AgentLoop` hay `Orchestrator` gọi `set_contract_context()`. Trong mọi lượt gọi LLM thực tế, `contract_context` luôn là `null`, còn thông tin hợp đồng lại bị nhồi lặp lại dưới dạng chuỗi thô trong `execution_history`.
4. **Chính sách "Ép Re-plan sau mọi Side-Effect" quá cứng nhắc (`agent_loop.py:662-674`):** Quy tắc ADR D4 yêu cầu re-plan sau công cụ có tác dụng phụ là hợp lý cho hành động nguy hiểm, nhưng áp dụng máy móc cho cặp thao tác nguyên tử `fs.write_poc` → `foundry.run_test` đã biến mỗi lần sửa PoC thành **2 lượt gọi LLM tách rời** (mất thêm 25–45 giây vô ích chỉ để LLM sinh câu lệnh gọi `foundry.run_test` đúng file vừa ghi 15ms trước).
5. **Tách `Orchestrator` cache theo `workspace_epoch` không phân biệt thư mục `src/` và `test/` (`orchestrator.py:31-37`):** `_is_sol_in_src_or_test()` tăng `workspace_epoch` mỗi khi LLM ghi PoC vào `test/veriagent_poc/*.t.sol`, trong khi mã nguồn đối tượng trong `src/` là **bất biến**. Hệ quả là toàn bộ cache đọc file `src/*` và kết quả phân tích tĩnh bị vô hiệu hóa hoàn toàn sau mỗi lần `write_poc`!

### 1.4. Các nút thắt cổ chai kiến trúc (Bottlenecks)

1. **Vòng lặp tuần tự 1-bước/lượt ở LLM:** Dù `Planner` cho phép tối đa 3 bước trong `HYPOTHESIS`/`VERIFY` (và không giới hạn ở `SCOPING`/`RECON`), LLM thường chỉ xuất 1 tool call mỗi lượt ở `SCOPING` và `VERIFY`, nhân tuyến tính tổng độ trễ với độ trễ API (`22–30s/lượt`).
2. **Mất thông tin phản hồi ở ranh giới `foundry_server.py` → `mcp_hub.py` → `agent_loop.py`:** `foundry_server.py` không nhúng chi tiết `violations` vào `message` khi `POC_LINT_FAILED`, và xóa sạch nội dung trace `-vvvv` thành `{"keys": [...]}` khi `len(stdout) > 4096` (`foundry_server.py:277`), tạo nút thắt "sửa PoC mù".
3. **Không có cơ chế tái sử dụng ngữ cảnh giữa các lượt (Stateless JSON dump):** Mỗi lượt gọi LLM, `Planner` đóng gói toàn bộ `AuditContext` vào một tin nhắn `user` mới duy nhất (`planner.py:112`). Với nhà cung cấp `openai_compat` (`llm/client.py:320-347`), không có thiết lập prompt caching rõ ràng (khác với nhánh `anthropic` ở dòng 289–303 có `cache_control: ephemeral`), nên toàn bộ system prompt + schemas + history phải tính phí và prefill lại từ đầu ở mỗi bước.

---

## 2. Phân tích Nguyên nhân Tốn Thời gian khi Audit 1 Smart Contract

### 2.1. Bằng chứng thực nghiệm từ 4 phiên chạy thực tế trong `.veriagent/`

| Phiên Audit (`audit_id`) | Đối tượng & Chế độ | Kết quả & Lý do dừng | Số bước / Số lượt LLM | Tổng thời gian hoạt động | Thời gian chờ LLM (% tổng) | Thời gian chạy MCP (% tổng) | Latency TB / Max mỗi lượt LLM |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `AUD-01M8HK6NSSRQ...` | `Vault.sol` (1 file, Autonomous) | `PARTIAL_STOPPED` (`max_steps=40`), 1 `CONFIRMED L3` | `40` / `34` | `822,8s` (`13,7p`) | **`786,7s` (`95,6%`)** | `36,1s` (`4,4%`) | `23,14s` / — |
| `AUD-01M8K2YXP201...` | `simple_dao.sol` (REPL, chỉ pha `VERIFY`) | `COMPLETED`, 1 `CONFIRMED L3` | `9` / `9` | `207,0s` (`3,5p`) | **`201,6s` (`97,4%`)** | `5,4s` (`2,6%`) | `22,40s` / — |
| `AUD-01M8NWDG7DNK...` | `2024-07-basin` (Trước khi sửa budget/scope) | `PARTIAL_STOPPED` (`max_tokens=200k`), `0` findings | `26` / `18` | `584,0s` (`9,7p`) | **`469,0s` (`80,3%`)** | `115,0s` (`19,7%`) | `26,05s` / — |
| `AUD-01M8NXQ13T2C...` | `2024-07-basin` (`--scope WellUpgradeable.sol`, Sau sửa) | `PARTIAL_STOPPED` (`max_duration_s=900`), 1 finding *(FP L3)*, 2 hyp chưa kịp chạy | `38` / `29` | `924,6s` (`15,4p`) | **`862,8s` (`93,3%`)** | `61,8s` (`6,7%`) | `29,75s` / **`86,51s`** |

> **Kết luận định lượng cốt lõi:** Trong mọi phiên chạy (từ 1 file đơn giản 19 dòng đến repo DeFi 32 file), **độ trễ suy luận LLM + gateway chiếm 80%–97% tổng thời gian**. Bản thân toàn bộ công cụ bảo mật (`fs`, `slither`, `foundry`) chỉ chiếm chưa tới 7% thời gian ở phiên Basin gần nhất!

### 2.2. Bóc tách chi tiết thời gian theo từng pha (Dữ liệu `trace.jsonl` — `AUD-01M8NXQ13T2C8DAC6ASN52ACDR`)

| Pha | Số lượt LLM | Thời gian LLM (s) | Số lệnh MCP | Thời gian MCP (s) | Tổng thời gian pha (s) | Tỷ trọng thời gian | Chi tiết các điểm nghẽn thực tế ghi nhận trong `trace.jsonl` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`SCOPING`** | `5` | `128,52s` | `4` | `31,24s` | **`159,76s`** | `17,3%` | 5 lượt LLM tuần tự 1-tool/lượt: `list_project` (`0,18s`), `read_file` x2 (`0,03s`), `foundry.compile_project` (`31,03s` — chiếm 50,2% tổng thời gian MCP!), rồi thêm 1 lượt LLM (`25,5s`) chỉ để gọi `request_phase_transition` |
| **`RECON`** | `3` | `44,62s` | `6` | `17,38s` | **`62,00s`** | `6,7%` | Lượt đầu gom 4 lệnh Slither song song (`get_ast` `1,29s`, `get_inheritance_graph` `0,75s`, `get_call_graph` `7,42s`, `run_detectors` `7,89s`). Sau đó input vọt từ `3.071 → 18.102` tokens; xảy ra **1 lượt retry validation** (Event #15 → #16 liên tiếp không gọi MCP) |
| **`HYPOTHESIS`** | `4` | `48,16s` | `2` | `0,01s` | **`48,17s`** | `5,2%` | Đọc lại file (`read_file` x2, 1 hit cache `0ms`), đề xuất 3 giả thuyết (Event #23: `19,5s`), rồi tốn thêm **1 lượt LLM riêng (`17,1s`, Event #24)** chỉ để gọi `request_phase_transition` sang `VERIFY` |
| **`VERIFY`** | **`17`** | **`641,52s`** | **`26`** | **`13,16s`** | **`654,68s`** | **`70,8%`** | Tốn `641,5s` chờ LLM chỉ để chạy `13,2s` công cụ! Cụ thể: `fs.read_file` x15 (`0,18s`, **0% cache hit**), `fs.write_poc` x5 (`0,05s`, **2 PoC bị ghi đè chưa từng test**), `foundry.get_storage_layout` x2 (`2,72s`), `foundry.run_test` x3 (`10,14s`, gồm 1 `COMPILER_ERROR`, 1 `POC_LINT_FAILED`, 1 pass). Event #50 mất **`86,5s`** do timeout/retry ẩn |
| **`REPORT`** | `0` | `0,00s` | `0` | `0,00s` | **`< 0,1s`** | `~0%` | Sinh báo cáo Markdown/JSON hoàn toàn bằng mã Python tất định (`ReportGenerator`) |
| **Tổng cộng** | **`29`** | **`862,82s`** | **`38`** | **`61,79s`** | **`924,61s`** | **`100%`** | Dừng đột ngột ở mốc `900s` khi mới xử lý xong 1/3 giả thuyết của `WellUpgradeable.sol` |

### 2.3. 6 nguyên nhân gốc gây tốn thời gian (xếp theo mức độ ảnh hưởng)

1. **Bùng nổ số lượt gọi LLM tuần tự do ép re-plan và đơn-bước (~45–55% thời gian lãng phí):**
   - Trong `VERIFY`, mỗi lần gọi `fs.write_poc` (`7–15ms`), `agent_loop.py:662-674` lập tức ngắt kế hoạch (`replan_required = True; break`). Kết quả: 5 lần `write_poc` bắt buộc phát sinh ít nhất 5 lượt gọi LLM tiếp theo (`~150–180s`).
   - Tại `SCOPING` và `HYPOTHESIS`, việc tách bước chuyển pha (`request_phase_transition`) ra 1 lượt LLM độc lập tốn thêm `25,5s` + `17,1s` = `42,6s` dù ngữ cảnh đã hoàn tất.
2. **Độ trễ API/gateway lớn kết hợp Retry + Fallback đồng bộ ẩn (`veriagent/llm/client.py:478-589`):**
   - Gateway thử nghiệm (`gpt-5.6-terra` / `gpt-6.2-astra`) có độ trễ trung bình `23–30s/call`, và khi gặp lỗi mạng/502/timeout (`timeout_s=60.0`), `LLMClient` đo `latency_ms` cộng dồn xuyên suốt các lần retry + exponential backoff + chuyển model fallback (dẫn chứng: Event #50 dài **`86.505ms`**, Event #52 + #53 liên tiếp mất `47,4s + 45,6s = 93s` chỉ cho 1 bước sửa lỗi!).
   - Ngoài ra, `client.py:500` tạo mới `httpx2.AsyncClient(...)` ở **mỗi lần gọi và mỗi attempt** thay vì tái sử dụng connection pool, mất thêm chi phí TLS handshake.
3. **Vòng lặp "Đọc lại file → Ghi PoC đè mà không test" do bug `workspace_epoch` và `_verify_non_poc_steps` (`orchestrator.py:31-37`, `agent_loop.py:612-621`):**
   - Như bằng chứng trong `trace.jsonl` (Events #38–#49 và #58–#65): Sau khi gọi `fs.write_poc`, `epoch` tăng lên (`1→2→3→4→5`), làm **mất toàn bộ cache đọc file** và đặt lại `_verify_non_poc_steps = 0`. Vì thế LLM liên tục đọc lại 3 file mỗi vòng (`fs.read_file` x15 trong `VERIFY`, `cached=False` 100%) rồi lại `write_poc` đè trước khi gọi `foundry.run_test` — tiêu tốn hơn **`200 giây`** vô ích!
4. **Sửa PoC "mù" do công cụ che giấu chi tiết lỗi (`foundry_server.py:208-218, 277`):**
   - Khi `POC_LINT_FAILED` xảy ra (Event #51), `error.message` chỉ báo câu chung chung `"PoC failed mandatory honesty/safety lint; forge test was not executed."` mà không chèn mảng `violations` vào thông điệp lỗi. LLM phải đoán mò qua 2 lượt gọi liên tiếp (Events #52–#53, `93s`) + đọc lại file + gọi lại `get_storage_layout` (`30s`) trước khi viết lại PoC!
   - Khi `forge test -vvvv` thất bại logic (`rc=1`, không phải lỗi biên dịch), `stdout` gần như luôn vượt `4096` bytes → dòng `277` thay toàn bộ `summary` bằng `{"keys": [...]}`! LLM không biết assertion nào fail hay revert lý do gì, dẫn đến nhiều vòng sửa PoC lặp lại.
5. **Cold-start biên dịch Foundry trên workspace mới sao chép (`cli/workspace.py:13-22`, `foundry.compile_project`):**
   - `prepare_isolated_workspace` loại trừ thư mục `out/` và `cache/` khi copy (`_COPY_IGNORE`), nên mọi phiên audit repo lớn như Basin phải chạy `forge build` lại từ đầu (tốn **`31,03s`** ở Event #08, chiếm >50% tổng thời gian MCP).
6. **Phình to kích thước L5 làm chậm thời gian xử lý prefill (TTFT) của LLM:**
   - Ngay sau khi `slither.run_detectors` + `slither.get_call_graph` chạy xong (Event #14), prompt đầu vào tăng gấp **5,9 lần** (`3.071 → 18.102` tokens), làm tăng đồng thời cả chi phí lẫn thời gian suy luận của gateway.

---

## 3. Phân tích Nguyên nhân Hệ thống Hay Phát sinh Lỗi

Dựa trên kiểm toán mã nguồn và phân tích toàn bộ 9 báo cáo trong `.veriagent/`, các lỗi thực tế chia thành **5 nhóm nguyên nhân gốc**:

### 3.1. Nhóm 1 — Lỗi Hạ tầng & Giao thức LLM (`veriagent/llm/client.py`, `veriagent/core/planner.py`)

| Hiện tượng lỗi | Nguyên nhân gốc trong mã nguồn | Hậu quả thực tế |
| :--- | :--- | :--- |
| **HTTP `502`/`503`/`429` & `TimeoutException`** | `LlmConfig.timeout_s = 60.0` (`client.py:42`) quá sát với độ trễ thực tế của gateway (`25–50s`, đỉnh `86,5s`). Khi retry tới `max_retries=3` × nhiều `fallback_models`, một lượt `create_plan()` có thể treo hàng trăm giây | Lãng phí toàn bộ ngân sách `max_duration_s=900`; dễ rơi vào `NO_PROGRESS_LIMIT` nếu hết retry |
| **HTTP `400` Safety/Content Policy hoặc lỗi định dạng schema** | `RETRYABLE_STATUS_CODES` chỉ gồm `{408, 429, 500, 502, 503, 504}` (`client.py:21`); khi model chính từ chối nội dung exploit/PoC (`400 Bad Request` policy refusal), `retryable=False` → `should_try_fallback=False` (`client.py:584`) nên **không chuyển sang model dự phòng** | Phiên audit thất bại hoặc đếm vào `consecutive_noops` và dừng với `NO_PROGRESS_LIMIT` dù model fallback có thể xử lý được |
| **LLM trả về text thuần không kèm `tool_calls`** | Xảy ra thường xuyên sau khi nhận lỗi khó hiểu (vd. `POC_LINT_FAILED`) hoặc khi ngữ cảnh dài. `Planner` phải tốn thêm 1 lượt gọi với `tool_choice="required"` (`planner.py:170-188`) | Gây 2 lượt gọi LLM liên tiếp không có MCP ở giữa (Events #15–#16, #52–#53 trong Basin), tốn thêm `18k` input tokens và `45–50s` mỗi lần |
| **Ghi nhận sai chi phí khi Fallback sang model khác** | `_parse_response()` (`client.py:410`) luôn tính `cost_usd` bằng `self._config.input_cost_per_1m_usd` của model chính, bất kể `active_model` là model fallback có đơn giá khác | Sai lệch ngân sách `--max-cost` và báo cáo telemetry |

### 3.2. Nhóm 2 — Lỗi Ngân sách & Dừng Sớm (`schemas/budget.py`, `cli/main.py`, `core/agent_loop.py`)

1. **`BUDGET_EXCEEDED: max_duration_s=900` không cấu hình được từ CLI:**
   - `BudgetConfig.max_duration_s` mặc định cứng là `900` giây (15 phút, `budget.py:52`), nhưng `cli/main.py:97-155` **không khai báo tham số `--max-duration-s`**.
   - Trong phiên Basin sau khi đã nâng `--max-tokens 800000` (`AUD-01M8NXQ13T2C8DAC6ASN52ACDR`), hệ thống mới tiêu `255.749 / 800.000` tokens (32%) và `$0,55 / $5,00` (11%) nhưng vẫn bị cắt ngang ở giây thứ 900, bỏ lại 2/3 giả thuyết ở trạng thái `UNVERIFIED`.
2. **`BUDGET_EXCEEDED: max_tokens=200000` (lịch sử) & `max_steps=40`:**
   - Trước khi nâng mặc định lên `800.000`, phiên Basin 1 (`AUD-01M8NWDG7DNK...`) hết `200.000` tokens ngay cuối pha `HYPOTHESIS` (`VERIFY = 0 bước`).
   - Phiên Vault đơn giản (`AUD-01M8HK6N...`) dừng sớm ở `max_steps=40` (dù mới xác nhận 1/2 giả thuyết) vì pha `VERIFY` đốt tới 29 bước cho việc đọc file và sửa PoC.
3. **`NO_PROGRESS_LIMIT` (`agent_loop.py:324-338`):**
   - Bất kỳ 3 lượt liên tiếp nào có `steps_executed == 0` và không chuyển pha/không kết luận giả thuyết đều chấm dứt toàn phiên. Khi `Planner` gặp lỗi LLM hoặc từ chối chuyển pha (`CoverageGate` chặn) 3 lần liên tiếp, toàn bộ giả thuyết còn lại bị ép thành `UNVERIFIED`.

### 3.3. Nhóm 3 — Lỗi Điều hướng (`--scope` drift, `RECON` phình to & Vòng lặp đọc file)

1. **Lệch `--scope` (đã cải thiện một phần, vẫn còn khe hở):**
   - Trước bản sửa gần đây (`AUD-01M8NWDG7DNK...`), dù mục tiêu là `WellUpgradeable.sol`, cả 2 giả thuyết sinh ra đều nhắm vào `src/Well.sol`.
   - Hiện tại `Planner._build_scope_directive()` (`planner.py:204-224`) và `AgentLoop._prioritize_by_scope()` (`agent_loop.py:349-370`) đã ưu tiên tốt hơn, **nhưng** `slither.run_detectors` (`slither_server.py:411-450`) và `slither.get_call_graph` vẫn quét toàn bộ thư mục dự án (32 file của Basin) thay vì ưu tiên lọc/nhóm kết quả thuộc `--scope` lên đầu, khiến ngữ cảnh `RECON` bị nhiễu bởi hàng chục cảnh báo ngoài phạm vi.
2. **`RECON` đốt bước nếu không bị trần:** Trước khi thêm `--max-recon-steps=6`, `RECON` chạy 15 bước đọc lan man. Sau khi đặt trần 6 bước, `RECON` xuống 6 bước nhưng vẫn gặp 1 lỗi quan trọng: nếu `RECON` bị cưỡng chế chuyển pha vì chạm trần 6 bước trong khi `slither.run_detectors` chưa kịp chạy (vd. LLM mải gọi `fs.read_file` 6 lần), pha `VERIFY` sau đó sẽ bị thiếu `has_recon_static_ok`!
3. **Vòng lặp đọc file không cache trong `VERIFY`:** Như đã chứng minh ở Mục 2.3, `epoch` bị tăng khi ghi `test/veriagent_poc/*` và `_verify_non_poc_steps` bị reset về `0` sau `fs.write_poc` (`agent_loop.py:613-619`), mở khóa cho LLM tiếp tục đọc 3 file/lần liên tục mà không bị `Orchestrator` chặn trùng lặp (`STUCK_DUPLICATE_CALL`) hay cache lại!

### 3.4. Nhóm 4 — Lỗi Foundry / PoC & Lỗ hổng False Positive L3 (NGHIÊM TRỌNG NHẤT)

1. **🔴 LỖ HỔNG NGHIÊM TRỌNG — PoC đảo ngược (Defensive Test) bị gán nhầm `CONFIRMED (L3, CRITICAL)`:**
   - **Bằng chứng không thể chối cãi** trong `.veriagent/workspaces/AUD-01M8NXQ13T2C8DAC6ASN52ACDR/workspace/test/veriagent_poc/PoC_HYP-01M8NXYWX5R2G35GF76HFB6EYR.t.sol`:
     ```solidity
     function test_UnprivilegedCallerCannotUpgradeProxy() public {
         ...
         vm.prank(user);
         vm.expectRevert();
         proxy.upgradeTo(wellAddress);

         assertEq(proxy.getImplementation(), implementationBefore);
         assertEq(proxy.owner(), ownerBefore);
     }
     ```
     Và trong `AUD-01M8NXQ13T2C8DAC6ASN52ACDR_report.json` (dòng 53–55, 90–94): `match_test: "test_UnprivilegedUpgradeIsRejected"`, `poc_lint_passed: true`, `passed: true` → **`status: "CONFIRMED"`, `verification_level: "L3"`, `severity: "CRITICAL"`**!
   - **Nguyên nhân gốc trong 3 module:**
     - `veriagent/mcp_servers/poc_lint.py` kiểm tra 5 luật (cấm `vm.store`/`vm.etch`/`vm.ffi`, cấm prank quyền lực, yêu cầu gọi target, yêu cầu `assert*`), nhưng **hoàn toàn không kiểm tra mẫu kiểm thử phòng thủ**: dùng `vm.expectRevert(...)` bao quanh lời gọi tấn công, đặt tên `test_*Cannot*` / `test_*Rejected*` / `test_*Reverts*`, hoặc chỉ khẳng định trạng thái không đổi.
     - `veriagent/core/verdict_engine.py:66-77` coi mọi `EvidenceType.POC_TEST` có `poc_lint_passed == True` và `passed == True` là **bằng chứng khai thác thành công L3**, không phân biệt test chứng minh lỗ hổng (*exploit succeeds*) với test chứng minh cơ chế bảo vệ (*guard blocks attack* → lẽ ra phải kết luận **`REJECTED`**!).
     - `veriagent/core/coverage_gate.py:112-136` ngay khi thấy `has_verified_l3_poc = True` đã lập tức đánh dấu đạt (`satisfied=True`) cho toàn bộ `STRUCTURE`/`STATIC`/`FUZZ`, đóng luôn cánh cửa kiểm chứng chéo!
2. **Lỗi biên dịch PoC do đoán sai tên contract / đường dẫn import (`COMPILER_ERROR`):**
   - Trong Basin (Event #32), LLM đoán `import {WellUpgradeableTest} from "../WellUpgradeable.t.sol"` trong khi tên thực tế trong file là `WellUpgradeTest` → fail biên dịch và tốn thêm 3 lượt LLM (~90s) để đọc file sửa lại.
3. **Bất tương thích Pragma `0.4.x`/`0.5.x` vs `0.8.x` & `minimal_offline` thiếu thư viện (`cli/workspace.py`):**
   - Với các bài SmartBugs dùng Solidity `0.4.x` (như `simple_dao.sol`), LLM thường viết `import "../src/simple_dao.sol"` trực tiếp trong file test `pragma solidity ^0.8.20` gây lỗi biên dịch đa phiên bản solc thay vì dùng `vm.deployCode(...)` + interface (do prompt L1/L2 không cung cấp mẫu snippet ngắn sẵn và thông tin `solc_pragma` từ `PreparedWorkspace` ở `workspace.py:118` không được truyền vào `ContextManager`!).
   - Ở chế độ `minimal_offline` (`workspace.py:24-109`), `Vm.sol` chỉ có 14 hàm cheatcode và **không có `console.sol`/`console2.sol`**, thiếu `deal(token, ...)`, `expectEmit`, `sign`, `snapshot`, `bound`. Nếu LLM import `forge-std/console.sol` hoặc dùng `vm.expectEmit` trên single-file không có vendor `forge-std`, `forge test` sẽ lỗi biên dịch ngay lập tức.
4. **Ẩn thông tin lỗi từ `foundry_server.py` (`foundry_server.py:208-218, 232-243, 277`):**
   - `POC_LINT_FAILED`: `violations` nằm trong payload nhưng `mcp_hub.py:525-530` ưu tiên lấy `payload.get("message")`, chỉ chứa chuỗi tĩnh không có lý do vi phạm.
   - `forge test` fail assertion (`rc != 0`): lệnh chạy kèm `-vvvv --json` (`foundry_server.py:221`), đầu ra thường > `4096` bytes nên dòng `277` cắt bỏ toàn bộ chi tiết fail thành `{"keys": [...]}`; đồng thời nếu `forge` in cảnh báo biên dịch trước JSON thì `json.loads(stdout)` thất bại và rơi vào `raw_preview[:1000]` (chỉ thấy header biên dịch, mất phần `[FAIL. Reason: ...]` ở cuối!).

### 3.5. Nhóm 5 — Lỗi Cấu hình & Kiến trúc triển khai

- `mcp_servers.json` bật 3 server chưa tồn tại (`w3goaudit`, `ocr`, `onchain`), gây `MCP_TRANSPORT_CRASH` / `ModuleNotFoundError` ngay khi chạy mặc định mà không truyền `--mcp-config`.
- `CoverageGate.check_stage_allowed()` (`coverage_gate.py:299-304`) bỏ qua thứ tự stage 1→2→3 nếu dự án đã có `>= 3` `ToolRun` bất kỳ (kể cả 3 lệnh `fs.read_file` trong `SCOPING`), làm suy yếu cam kết thứ tự stage trong ADR D2.

---

## 4. Tính toán Lượng Token & Chi phí Cần thiết khi Chạy

### 4.1. Phân rã thành phần Token (Đo đạc trực tiếp từ mã nguồn & `trace.jsonl`)

Mỗi lượt gọi LLM trong VeriAgent có cấu trúc đầu vào gồm **2 thành phần cố định** và **1 thành phần biến đổi**:

$$T_{\text{in}}^{(i)} = \underbrace{T_{\text{L0–L3}} + T_{\text{L4}}(p_i) + T_{\text{wrapper}}}_{\text{Cố định theo pha } p_i} + \underbrace{T_{\text{L5}}^{(i)}}_{\text{Biến đổi (Context + History + Feedback)}}$$

#### A. Thành phần cố định mỗi lượt gọi LLM (đo trực tiếp từ `veriagent/prompts/` và schema 14 MCP tools + 2 meta-tools)

| Thành phần | Kích thước đo thực tế (chars) | Ước lượng Tokens (~4 chars/tok) | Ghi chú |
| :--- | :---: | :---: | :--- |
| `L0` (`l0_role_rules.md`) | `1.292` | `~323` | Tĩnh, xuất hiện mọi lượt |
| `L1` (`l1_methodology.md`) | `2.190` | `~548` | Tĩnh, xuất hiện mọi lượt |
| `L2` (`l2_checklists.md`) | `2.376` | `~594` | Tĩnh, xuất hiện mọi lượt |
| `L3` (`l3_evidence_triage.md`) | `1.905` | `~477` | Tĩnh, xuất hiện mọi lượt |
| **Tổng System Prompt (L0–L3)** | **`7.763`** | **`~1.941`** | Rất gọn; tốt cho Prompt Caching |
| `L4` — Pha `SCOPING` (3 MCP + 2 meta) | `2.366` | `~591` | `fs.list_project`, `fs.read_file`, `foundry.compile_project` + 2 meta |
| `L4` — Pha `RECON` (8 MCP + 2 meta) | `4.705` | `~1.176` | 4 `fs` + 4 `slither` + 2 meta |
| `L4` — Pha `HYPOTHESIS` (4 MCP + 2 meta) | `3.123` | `~780` | 3 `fs` + `foundry.get_storage_layout` + 2 meta |
| `L4` — Pha `VERIFY` (11–12 MCP + 2 meta)* | `6.301–7.196` | `~1.575–1.799` | *Lưu ý: `ContextManager:292` lọc bỏ tool `STATIC` ở `VERIFY` (`slither.query_findings` ~`223` tok) nên thực tế gửi 11 MCP + 2 meta ≈ `1.575` tok* |
| Khung `user_prompt` + Scope Directive | `400–800` | `~100–200` | `Current Phase`, `Objective`, `Target Scope` |
| **Tổng nền cố định / 1 lượt gọi** | **`10,5k–15,3k`** | **`~2.650–3.750`** | *(Khớp sát với Event #01 Basin thực tế: **`2.470` input tokens** ở lượt đầu tiên khi L5 rỗng!)* |

> **Cảnh báo khi tích hợp đủ 7 MCP server (thêm `w3goaudit`, `ocr`, `onchain`, `echidna`):** Mỗi MCP tool tiêu tốn trung bình `~120` tokens schema. Thêm ~10–12 tool mới sẽ đẩy `L4` ở `VERIFY` từ `~1.600` lên `~3.000` tokens/lượt (nền cố định tăng lên `~5.100` tokens/lượt).

#### B. Thành phần biến đổi (`L5 — AuditContext`) và sự tăng trưởng theo $N$ bước

| Nguồn dữ liệu vào L5 | Kích thước điển hình | Ảnh hưởng thực tế lên `input_tokens` |
| :--- | :--- | :--- |
| Hợp đồng đơn giản (`Vault.sol`, `simple_dao.sol`: 19–27 dòng) | `522–585` chars (`~130–146` tok) | Nhỏ; phần lớn L5 đến từ kết quả Slither & JSON lịch sử bước |
| Hợp đồng trung bình (`WellUpgradeable.sol`: 133 dòng) | `5.807` chars (`~1.451` tok) | Kết hợp file test/base (`Well.sol` ~`8.743` tok, cắt trần `6.000` chars ≈ `1.500` tok/entry ở `context_manager.py:202`) |
| Toàn bộ repo DeFi (`2024-07-basin/src/`: 32 file, 8.844 dòng) | `398.593` chars (`~99.648` tok) | Không thể nạp hết 1 lần; phụ thuộc `--scope` và đọc chọn lọc |
| Output `slither.run_detectors` + `slither.get_call_graph` | `+15.000` tokens/lượt | **Đỉnh điểm trong Basin `RECON`:** input tăng từ `3.071` → `18.102` tok (vì `has_findings` bỏ qua nén ở `context_manager.py:365-368`, và `printers[:10]` của `get_call_graph` chứa DOT thô) |
| Cửa sổ lịch sử `execution_history` (`context_manager.py:360-378`) | Giữ nguyên 5 bước gần nhất (tối đa `6.000` chars/trường ≈ `1.500` tok/bước) + các bước có `findings` | Trong `VERIFY`, mỗi lượt gọi giữ 5 bước gần nhất → trung bình **`6.500–12.500` input tokens/lượt** (trần cứng `DEFAULT_CONTEXT_TOKEN_BUDGET = 36.000`) |
| **Output tokens mỗi lượt gọi** | `25–150` tok (gọi tool thường); `350–800` tok (đề xuất giả thuyết / viết PoC) | **Tỷ lệ thực đo `Input : Output`:** Vault = **`17,5 : 1`**; Basin-2 = **`37,7 : 1`**; Basin-1 = **`100,2 : 1`**! ⇒ **85%–95% hóa đơn USD đến từ Input tokens** |

Tổng lượng token tích lũy sau $N$ lượt gọi tuân theo công thức gần đúng:
$$T_{\text{in}}(N) \approx N \cdot \overline{T}_{\text{fixed}} + \sum_{i=1}^{N} \min\!\big(T_{\text{L5}}^{(i)},\; 36\,000\big), \qquad T_{\text{out}}(N) \approx N_{\text{nav}} \cdot 110 + N_{\text{gen}} \cdot 550$$
trong đó $N_{\text{nav}}$ là số lượt điều hướng/gọi tool và $N_{\text{gen}}$ là số lượt sinh giả thuyết hoặc viết/sửa mã PoC.

### 4.2. Bảng ước lượng Token, Thời gian và Chi phí theo 3 Mức độ Phức tạp (Kiến trúc hiện tại)

*Đơn giá tham chiếu từ bảng `MODEL_PRICING_PER_1M_USD` trong `veriagent/cli/main.py:29-45`:*
- **Nhóm tiết kiệm** (`gpt-4o-mini` / `gemini-2.5-flash`): `$0,15` / 1M input — `$0,60` / 1M output.
- **Nhóm tiêu chuẩn** (`gpt-4.1` / `gpt-6` / tương đương phiên đo Basin): `$2,00` / 1M input — `$8,00` / 1M output.
- **Nhóm cao cấp** (`claude-sonnet-4` / `claude-3.7-sonnet`): `$3,00` / 1M input — `$15,00` / 1M output.

| Tiêu chí ước lượng | **Mức 1 — Đơn giản**<br>*(1 file `.sol` độc lập: `Vault.sol`, SmartBugs `simple_dao.sol`, 20–150 dòng, 1–2 giả thuyết)* | **Mức 2 — Trung bình**<br>*(1 contract `--scope` trong repo lớn: `WellUpgradeable.sol` / Basin, 2–4 giả thuyết)* | **Mức 3 — Phức tạp**<br>*(Protocol DeFi multi-contract: 5–15 core contracts tương tác chéo, 8–15 giả thuyết)* |
| :--- | :---: | :---: | :---: |
| **Số bước MCP (`executed_steps`)** | `18 – 35` bước | `45 – 75` bước | `110 – 200` bước |
| **Số lượt gọi LLM ($N$)** | `15 – 30` lượt | `35 – 60` lượt | `80 – 160` lượt |
| **Input tokens trung bình / lượt** | `4.500 – 6.500` tok | `7.500 – 10.500` tok | `11.000 – 16.000` tok |
| **Tổng Input tokens** | **`80k – 180k`** | **`300k – 550k`** | **`900k – 2.200k`** |
| **Tổng Output tokens** | **`4k – 9k`** | **`10k – 20k`** | **`25k – 60k`** |
| **Tổng Tokens (`In + Out`)** | **`85k – 190k`** | **`310k – 570k`** | **`925k – 2.260k`** |
| **Chi phí — Tiết kiệm (`$0,15 / $0,60`)** | **`$0,015 – $0,032`** | **`$0,051 – $0,095`** | **`$0,15 – $0,37`** |
| **Chi phí — Tiêu chuẩn (`$2,00 / $8,00`)** | **`$0,19 – $0,43`** | **`$0,68 – $1,26`** | **`$2,00 – $4,88`** |
| **Chi phí — Cao cấp (`$3,00 / $15,00`)** | **`$0,30 – $0,68`** | **`$1,05 – $1,95`** | **`$3,08 – $7,50`** |
| **Thời gian — API trực tiếp (`4–7s/lượt`)** | `1,5 – 4 phút` | `4 – 9 phút` | `10 – 26 phút` |
| **Thời gian — Proxy gateway (`22–30s/lượt`)** | `6 – 14 phút` | `16 – 30 phút` | `35 – 80 phút` *(không nên chạy 1 phiên đơn)* |
| **Dữ liệu kiểm chứng thực tế** | Vault: `174k tok`, `34 LLM`, `13,7p`; SimpleDAO (chỉ VERIFY): `36k tok`, `9 LLM`, `3,5p` | Basin-2 (1/3 hyp xong): `256k tok`, `29 LLM`, `$0,55`, `15,4p` (dừng vì `900s`) | Ngoại suy từ Basin `src/` (`99,6k` tok code gốc) × 8–15 giả thuyết |

> **Dự báo sau khi triển khai nhóm tối ưu P0 + P1 (Mục 5):** Số lượt gọi LLM giảm **40–55%**, kích thước input trung bình giảm **25–35%** (và giảm thêm **40–60%** chi phí input nếu bật Prompt Caching cho prefix cố định) ⇒ Chi phí thực tế cho **Mức 2** có thể hạ xuống chỉ còn **`160k–300k` tokens (`$0,30–$0,65` ở tầng `$2/$8`)** và thời gian chạy giảm xuống còn **`7–14 phút`** ngay cả trên gateway chậm (hoặc **`2–4 phút`** trên API trực tiếp).

### 4.3. Khuyến nghị Ngưỡng Cấu hình CLI Tối ưu theo từng Mức

*(Lưu ý: `--max-duration-s` hiện chưa có trên CLI — thuộc hạng mục P0 cần bổ sung ngay vào `veriagent/cli/main.py`)*

| Tham số CLI / Budget | Mặc định hiện tại | **Mức 1 — Đơn giản** (1 `.sol`) | **Mức 2 — Trung bình** (`--scope` 1 contract) | **Mức 3 — Phức tạp** (Multi-contract DeFi*) |
| :--- | :---: | :---: | :---: | :---: |
| `--max-steps` | `80` | `45` | `90` | `160 – 200` |
| `--max-recon-steps` | `6` | `4` | `6` | `10` |
| `VERIFY` phase cap (`max_steps_per_phase`) | `40` | `25` | `60` | `120` |
| `--max-tokens` | `800.000` | `300.000` | `750.000` | `2.500.000` |
| `--max-duration-s` *(cần bổ sung CLI)* | `900s` (cứng) | `600s` (10p) | `1.800s` (30p) *(hoặc `900s` với API nhanh)* | `3.600s` (60p) |
| `--max-cost` (USD — tầng `$2/$8`) | `$5,00` | `$1,00` | `$2,50` | `$8,00` |
| Chiến lược vận hành khuyến nghị | Autonomous | `autonomous` | `autonomous --scope <file>` | **Chia đợt theo nhóm contract bằng `--scope` (tái sử dụng `ProjectStore` SQLite giữa các phiên)** hoặc chạy `repl` với `/hypo` & `/verify` |

*\*Với Mức 3, thay vì chạy 1 phiên monolithic dài 60–80 phút dễ gặp lỗi mạng/ngân sách, kiến trúc SQLite liên phiên (`ProjectStore`) cho phép chạy liên tiếp 3–4 phiên `--scope` trên từng cụm contract (vd. Core Pool → Oracle → Governance/Upgradeable), giữ nguyên toàn bộ finding/evidence trong cùng `project_store.sqlite`.*

---

## 5. Đề xuất Phương án Chỉnh sửa theo Mức độ Ưu tiên

### 5.1. Nhóm P0 — Bắt buộc sửa ngay (Loại bỏ False Positive L3, sửa lỗi chặn chạy & giảm 45–60% thời gian)

| Mã | Hạng mục chỉnh sửa | Module / File mục tiêu | Vấn đề giải quyết | Tác động dự kiến định lượng | Độ phức tạp |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **P0-1** | **Chặn PoC phòng thủ / đảo ngược & phân loại đúng `REJECTED` vs `CONFIRMED`** | `veriagent/mcp_servers/poc_lint.py`, `veriagent/core/verdict_engine.py`, `veriagent/prompts/l3_evidence_triage.md` | PoC dùng `vm.expectRevert()` chứng minh hàm *bị chặn đúng cách* (`test_UnprivilegedCallerCannotUpgradeProxy`) đang bị gán nhầm **`CONFIRMED (L3, CRITICAL)`** | **Loại bỏ 100% lỗi False Positive L3 do đảo ngược assertion**; tăng trực tiếp Precision của benchmark. Phân biệt rõ: PoC khai thác thành công (`exploit_succeeded=True`, không `expectRevert` quanh payload chính) → L3 `CONFIRMED`; PoC xác nhận guard revert → ghi nhận `reverted_at_guard=True` để `VerdictEngine` xử lý `REJECTED` | **Trung bình** (~4–6 giờ) |
| **P0-2** | **Truyền đủ chi tiết `violations` (PoC Lint) và tóm tắt lỗi Fail/Revert của `forge test`** | `veriagent/mcp_servers/foundry_server.py`, `veriagent/core/mcp_hub.py` | Hiện `POC_LINT_FAILED` giấu danh sách `violations` khỏi `error.message`; `forge test -vvvv` fail bị cắt sạch thành `{"keys": [...]}` khi `stdout > 4096` bytes | **Loại bỏ vòng lặp sửa PoC "mù"**; giảm **1–3 lượt LLM (`30–90s`, `15k–35k` tok)** mỗi giả thuyết khi PoC gặp lỗi lint/revert | **Thấp** (~2–3 giờ) |
| **P0-3** | **Tách `workspace_epoch` cho `src/` vs `test/veriagent_poc/` & bỏ ép re-plan mù sau `fs.write_poc` (hoặc gộp tự chạy lint+test)** | `veriagent/core/orchestrator.py`, `veriagent/core/agent_loop.py`, `veriagent/mcp_servers/fs_server.py` | Ghi PoC vào `test/veriagent_poc/` đang làm tăng `workspace_epoch` (mất sạch cache đọc `src/`), reset `_verify_non_poc_steps = 0`, và ép ngắt plan (`break`) tốn thêm 1 lượt LLM chỉ để gọi `foundry.run_test` | **Giảm 35–45% số lượt gọi LLM trong `VERIFY` (~200–280s/phiên Basin)**; khôi phục tỷ lệ cache hit đọc `src/` trong `VERIFY` từ `0%` lên `>70%`; xóa triệt để hiện tượng ghi đè PoC mà chưa test | **Trung bình** (~4–6 giờ) |
| **P0-4** | **Bổ sung cờ CLI `--max-duration-s`, `--llm-timeout-s` và tách cấu hình `mcp_servers.json` mặc định hợp lệ** | `veriagent/cli/main.py`, `veriagent/llm/client.py`, `mcp_servers.json` | Không chỉnh được trần `900s` qua CLI; `LlmConfig.timeout_s=60s` quá ngắn cho gateway; `mcp_servers.json` bật 3 server chưa tồn tại (`w3goaudit`, `ocr`, `onchain`) | **Loại bỏ 100% lỗi khởi động out-of-the-box** và tình trạng dừng ngang ở `900s` khi token/cost vẫn còn dư | **Thấp** (~1–2 giờ) |
| **P0-5** | **Khởi động lười thực sự (True Lazy-Start) & tái sử dụng kết nối HTTP (`httpx.AsyncClient`)** | `veriagent/core/mcp_hub.py`, `veriagent/llm/client.py` | `McpClientHub.list_tools(phase)` đang spawn toàn bộ server kể cả server không thuộc pha hiện tại; `LLMClient` mở kết nối mới ở mỗi attempt | Giảm độ trễ khởi động `SCOPING` (`2–5s`), tránh crash phiên vì 1 server chưa dùng bị lỗi; ổn định đường truyền LLM + fallback khi gặp lỗi `400` content-policy | **Thấp–TB** (~3–4 giờ) |

### 5.2. Nhóm P1 — Tối ưu Token, Tốc độ Pha đầu & Chất lượng PoC

| Mã | Hạng mục chỉnh sửa | Module / File mục tiêu | Vấn đề giải quyết | Tác động dự kiến định lượng | Độ phức tạp |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **P1-1** | **Bootstrap tất định pha `SCOPING` + tự chuyển pha khi không cần LLM** | `veriagent/core/agent_loop.py`, `veriagent/cli/workspace.py` | `SCOPING` đang tốn 5 lượt LLM (`128,5s`) chỉ để làm chuỗi cố định: `list_project` → đọc file trong `--scope` → `compile_project` → chuyển pha. Tương tự `HYPOTHESIS` tốn thêm 1 lượt (`17,1s`) chỉ để gọi `request_phase_transition` | **Giảm 80% thời gian pha `SCOPING` (~100–120s/phiên)** và cắt bỏ lượt gọi chuyển pha thừa (`~15–25s`, `~15k–25k` tok) | **Trung bình** (~4–6 giờ) |
| **P1-2** | **Nén thông minh đầu ra `slither.run_detectors` & `slither.get_call_graph` theo `--scope` + nối dây `ContractContext`** | `veriagent/mcp_servers/slither_server.py`, `veriagent/core/context_manager.py`, `veriagent/core/agent_loop.py` | Output Slither đẩy input từ `3.071 → 18.102` tok (chứa DOT raw và hàng chục cảnh báo ngoài `--scope`); `ContractContext` chưa bao giờ được điền dữ liệu | **Giảm 50–70% đỉnh token pha `RECON`/`HYPOTHESIS`** (từ `18k` xuống `~5k–7k` tok/lượt); tăng độ chính xác nhắm trúng `--scope` | **Trung bình** (~5–8 giờ) |
| **P1-3** | **Tối ưu Prompt Caching, đơn giá Fallback & bảo toàn `solc_pragma` + `forge-std` offline đầy đủ** | `veriagent/llm/client.py`, `veriagent/cli/workspace.py`, `veriagent/prompts/l1_methodology.md` | Nhánh `openai_compat` chưa tận dụng caching/tiền tố ổn định; tính sai cost khi fallback; `minimal_offline` thiếu `console.sol`/cheatcode; LLM hay lỗi import với hợp đồng `0.4.x` | **Giảm 30–50% chi phí Input** trên các nhà cung cấp hỗ trợ Prompt Caching; giảm **>50% lỗi `COMPILER_ERROR`** trên bộ SmartBugs (`0.4.x`) và repo không có vendor `forge-std` | **Trung bình** (~4–6 giờ) |
| **P1-4** | **Siết chặt điều kiện `CoverageGate` & tính chi phí theo `active_model`** | `veriagent/core/coverage_gate.py`, `veriagent/cli/main.py` | `check_stage_allowed()` hiện bỏ qua thứ tự stage nếu `len(tool_runs) >= 3`; trần `RECON` có thể bỏ sót `slither.run_detectors` trước khi sang `HYPOTHESIS`; cost khi fallback tính theo giá model chính | Đảm bảo tuân thủ chặt ADR D2 & tính toàn vẹn khoa học của số liệu chi phí trong báo cáo thực nghiệm | **Thấp** (~2–3 giờ) |
| **P1-5** | **Tái sử dụng build cache Foundry có chọn lọc khi tạo workspace** | `veriagent/cli/workspace.py` | `foundry.compile_project` tốn `31,03s` mỗi phiên mới trên Basin vì không sao chép `out/` & `cache/` | **Giảm thời gian `compile_project` từ ~31s xuống ~2–4s** khi chạy lặp nhiều lần trên cùng repo (đặc biệt hữu ích cho benchmark $N \ge 3$ lần chạy) | **Thấp** (~2 giờ) |

### 5.3. Nhóm P2 — Hoàn thiện Kiến trúc Dài hạn (Đáp ứng trọn vẹn `topic.md` & ADR D1–D14)

| Mã | Hạng mục chỉnh sửa | Module / File mục tiêu | Vấn đề giải quyết | Tác động dự kiến định lượng | Độ phức tạp |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **P2-1** | **Triển khai các MCP server còn lại (`w3goaudit`, `ocr`, `onchain`) và plugin mẫu `echidna`** | `veriagent/mcp_servers/{w3goaudit,ocr,onchain}_server.py`, `plugins/template_mcp_server/echidna_server.py` | Hiện chỉ có 1 static engine (`slither`), nên luật `CONFIRMED (L2 + >=2 independent static engines)` trong ADR D3 không kích hoạt được; thiếu chứng minh tính mở rộng plugin D14 | Kích hoạt đầy đủ cơ chế đối chiếu đa công cụ (`L2 + >=2 engines`), tăng Recall cho lỗi logic/access control khó viết PoC, hoàn thiện đầy đủ phạm vi luận văn | **Cao** (~2–4 ngày) |
| **P2-2** | **Định tuyến mô hình theo pha (Model Tier Routing)** | `veriagent/llm/client.py`, `veriagent/core/planner.py`, `veriagent/cli/main.py` | Hiện dùng cùng 1 model đắt/chậm cho cả bước điều hướng đơn giản (`SCOPING`/`RECON`) lẫn bước suy luận sâu (`HYPOTHESIS`/viết PoC) | Dùng model nhanh/rẻ (`Flash`/`Mini`) cho `SCOPING`/`RECON` và model mạnh (`Pro`/`Sonnet`/`GPT-5+`) cho `HYPOTHESIS`/`VERIFY` → **giảm thêm 25–40% chi phí & 20–30% tổng thời gian** mà không giảm chất lượng PoC | **Trung bình** (~4–6 giờ) |
| **P2-3** | **Song song hóa xác minh độc lập nhiều giả thuyết & bộ nhớ mẫu PoC theo repo** | `veriagent/core/agent_loop.py`, `veriagent/memory/project_store.py` | Khi có 3–10 giả thuyết trong cùng repo, chạy tuần tự từng giả thuyết kéo dài thời gian tuyến tính | Chạy song song 2–3 worker trên các bản sao `test/veriagent_poc/` độc lập (hoặc tái sử dụng harness `setUp()` chuẩn của repo) → **tăng tốc 2–2,5× cho Mức 2 & Mức 3** | **Cao** (~2–3 ngày) |

---

## 6. Lộ trình Thực thi Đề xuất (Tối ưu cho Tiến độ Đồ án / Benchmark)

1. **Đợt 1 (Ưu tiên tuyệt đối trước khi chạy lại Benchmark — ~1–2 ngày):** Triển khai toàn bộ **P0-1 → P0-5**. Đây là điều kiện tiên quyết để đảm bảo tính khoa học (không có False Positive L3 từ PoC đảo ngược), không bị cắt ngang ở mốc `900s`, và cắt giảm gần một nửa thời gian chạy trên từng hợp đồng.
2. **Đợt 2 (Tối ưu trước khi chạy thực nghiệm quy mô lớn $N \ge 3$ — ~2 ngày):** Triển khai **P1-1 → P1-5** để đưa thời gian chạy Mức 2 về dưới `10–14 phút` (hoặc `2–4 phút` với API trực tiếp) và giảm chi phí token xuống mức bền vững cho toàn bộ tập SmartBugs + DVD + Public Audits.
3. **Đợt 3 (Hoàn thiện phạm vi luận văn — ~3–5 ngày):** Triển khai **P2-1** (ít nhất thêm 1 static server thứ hai như `ocr` hoặc `w3goaudit` và reference plugin `echidna`) + **P2-2** (model routing theo pha) để chứng minh trọn vẹn kiến trúc Open-Closed D1/D2/D3/D14.
