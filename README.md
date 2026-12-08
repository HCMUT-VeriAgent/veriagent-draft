# VeriAgent

> **Evidence-first Agentic Smart Contract Security Audit Assistant over MCP**
> Phiên bản package: `0.1.0` · Python `>= 3.11` · Kiến trúc tuân theo [`docs/ADR-v2-accepted.md`](docs/ADR-v2-accepted.md) (D1–D14)

VeriAgent là trợ lý kiểm toán bảo mật hợp đồng thông minh (Solidity) dạng **agentic**: một LLM đóng vai trò lập kế hoạch và đề xuất giả thuyết, nhưng **mọi công cụ kiểm toán đều chạy trong các MCP server cô lập qua `stdio`**, và **mọi kết luận (`CONFIRMED` / `REJECTED` / `UNVERIFIED`), mức xác minh (`L1`/`L2`/`L3`), độ nghiêm trọng (`Severity`) và khuyến nghị đều do mã nguồn tính toán tất định** từ `ToolRun` + `Evidence` — LLM không bao giờ được tự gán kết luận.

---

## Mục lục

1. [Tổng quan & Nguyên tắc thiết kế](#1-tổng-quan--nguyên-tắc-thiết-kế)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Vòng đời Audit & Các pha](#3-vòng-đời-audit--các-pha)
4. [Mức xác minh, Quy tắc kết luận & Severity](#4-mức-xác-minh-quy-tắc-kết-luận--severity)
5. [Cài đặt môi trường](#5-cài-đặt-môi-trường)
6. [Cấu hình LLM & biến môi trường](#6-cấu-hình-llm--biến-môi-trường)
7. [Sử dụng CLI & Chế độ REPL](#7-sử-dụng-cli--chế-độ-repl)
8. [Chạy Smoke Test End-to-End](#8-chạy-smoke-test-end-to-end)
9. [Đọc kết quả đầu ra](#9-đọc-kết-quả-đầu-ra)
10. [Danh mục MCP server & tool](#10-danh-mục-mcp-server--tool)
11. [Cấu trúc thư mục](#11-cấu-trúc-thư-mục)
12. [Phát triển & Mở rộng](#12-phát-triển--mở-rộng)
13. [Evaluation Harness](#13-evaluation-harness)
14. [Trạng thái hiện tại & Giới hạn đã biết](#14-trạng-thái-hiện-tại--giới-hạn-đã-biết)
15. [Xử lý sự cố](#15-xử-lý-sự-cố)
16. [Tài liệu liên quan](#16-tài-liệu-liên-quan)

---

## 1. Tổng quan & Nguyên tắc thiết kế

VeriAgent kết hợp **khám phá mã nguồn** (`fs` MCP), **hai động cơ phân tích tĩnh độc lập** (`slither` và `w3goaudit` MCP), và **kiểm thử động / fuzzing có PoC Lint** (`foundry` MCP) trong vòng lặp *Plan → Act → Observe → Reflect*, lưu toàn bộ trạng thái và bằng chứng vào SQLite (`ProjectStore`) để hỗ trợ kiểm toán tăng dần giữa các phiên.

| Nguyên tắc | Mô tả | ADR |
| --- | --- | --- |
| **MCP-only tool execution** | Mọi tool chạy trong MCP server riêng qua `stdio` JSON-RPC (`initialize → tools/list → tools/call`). Tuyệt đối không có in-process adapter gọi `slither`/`w3goaudit`/`forge` trực tiếp trong `veriagent/core/`. | D1, D14 |
| **Open-Closed core** | `veriagent/core/` **không hard-code** tên tool/server. Pha, capability, stage, timeout và safety hints đều đọc động từ `tools/list` (`annotations` + `_meta.veriagent`). Được kiểm tra tự động bởi `tests/core/test_no_hardcoded_tools.py`. | D2, D5 |
| **Coverage Gate & Stage Order** | Không giả thuyết nào được kết luận khi chưa qua `CoverageGate` (đủ tool theo capability, đúng thứ tự `stage` 1 → 2 → 3 → 4, `target_location` giao nhau hoặc có PoC `.t.sol` / guard proof hợp lệ). | D2, D4 |
| **Code-owned verdict & severity** | `VerdictEngine` tính `verification_level` (`L1`/`L2`/`L3`) và trạng thái cuối; `taxonomy.py` tính `Impact × Likelihood → Severity` và khuyến nghị SWC/OWASP. LLM chỉ gọi `propose_hypotheses`, `request_phase_transition` và MCP tools. | D3, D11 |
| **PoC Lint & Anti-Inverted Test** | `foundry` MCP server chặn PoC gian lận (`vm.store`, `vm.etch`, `vm.ffi`, `vm.prank` giả mạo `owner`/`admin`…, thiếu lời gọi contract mục tiêu/assert) **trước khi** chạy `forge test`, và tách rạch ròi test khai thác (`exploit_reproduced=True`) với test chứng minh guard (`verify_guard=True` → `REJECTED`). | D3 |
| **Sandbox Isolation & Build Cache** | Không bao giờ sửa thư mục đích; sao chép sang `.veriagent/workspaces/<audit_id>/workspace/`, tự scaffold Foundry + `forge-std` offline cho file `.sol` lẻ, tái sử dụng build cache theo mã băm SHA-256 (`.veriagent/build_cache/`), cưỡng chế `FOUNDRY_FFI=false` và `fs_permissions=[]`. | D9 |
| **Observability** | Mọi LLM call và MCP call được ghi vào `trace.jsonl` (`model`, `temperature=0.0`, tokens, cost, latency, `args_hash`, `status`, `resource_uri`, `cached`). | D13 |

---

## 2. Kiến trúc hệ thống

### 2.1 Sơ đồ thành phần & luồng thực thi

```mermaid
flowchart TD
    CLI["CLI: veriagent.cli.main audit"] --> WS["Workspace Manager (copy, scaffold, build cache)"]
    CLI --> MC["ModeController (AUTONOMOUS / REPL)"]
    CLI --> RG["ReportGenerator (IAuditReport: Markdown + JSON)"]
    MC --> AL["AgentLoop (5-phase FSM, SCOPING bootstrap, rule-based Reflect)"]
    MC -->|"/run"| ORC

    AL --> PL["Planner (IPlanning)"]
    PL --> CM["ContextManager (L0-L5 prompt, token budget 36k)"]
    PL --> LLM["LLMClient (IReasoning: openai_compat / anthropic + fallback)"]
    CM -->|"L4: tools/list"| HUB
    CM -->|"L5: prior findings"| PS

    AL --> ORC["Orchestrator (workspace_epoch/poc_epoch cache, stuck detection)"]
    AL --> CG["CoverageGate (Dynamic Verification Matrix)"]
    AL --> VE["VerdictEngine (L1/L2/L3 -> CONFIRMED/REJECTED/UNVERIFIED)"]
    AL --> PS

    ORC --> HUB["McpClientHub (stdio, phase lazy-start, timeout, restart <= 2)"]
    ORC --> PS[("ProjectStore SQLite (7 tables)")]
    ORC --> TL["TraceLogger trace.jsonl"]
    LLM --> TL

    HUB -->|stdio JSON-RPC| FS["fs MCP server"]
    HUB -->|stdio JSON-RPC| SL["slither MCP server"]
    HUB -->|stdio JSON-RPC| W3["w3goaudit MCP server"]
    HUB -->|stdio JSON-RPC| FD["foundry MCP server + PoC Lint"]

    RG --> TL
```

### 2.2 Thành phần chính

| Thành phần | File | Vai trò |
| --- | --- | --- |
| CLI | [`veriagent/cli/main.py`](veriagent/cli/main.py) | Tự nạp `.env`, parse tham số `audit`, tra bảng đơn giá model (kèm fallback pricing), chuẩn bị workspace cô lập & build cache, chạy phiên, xuất báo cáo. |
| Workspace Manager | [`veriagent/cli/workspace.py`](veriagent/cli/workspace.py) | Sao chép target sang `.veriagent/workspaces/<audit_id>/workspace/`, auto-scaffold `foundry.toml` (multi-solc, `ffi=false`) + `forge-std` offline (`vendored_copy` / `minimal_offline` kèm `console.sol`/`console2.sol`), lưu/khôi phục build cache `.veriagent/build_cache/` (hỗ trợ đường dẫn dài `\\?\` trên Windows). |
| ModeController | [`veriagent/cli/mode_controller.py`](veriagent/cli/mode_controller.py) | Điều khiển chế độ `AUTONOMOUS` hoặc `REPL` (`/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`, `/quit`, `/exit`, chỉ dẫn tự do) và đồng bộ hash `.sol` phát hiện `STALE`. |
| Approval Policies | [`veriagent/cli/policies.py`](veriagent/cli/policies.py) | `AutonomousPolicy` (tự duyệt) và `ReplApprovalPolicy` (tự duyệt tool read-only, hỏi `[REPL Gate] ... [y/n]:` trước tool có side-effect, hỗ trợ `n: <lý do>`). |
| AgentLoop | [`veriagent/core/agent_loop.py`](veriagent/core/agent_loop.py) | FSM 5 pha, deterministic `SCOPING` bootstrap (0 LLM call), đảm bảo static scan trước khi rời `RECON`, tự chuyển `HYPOTHESIS → VERIFY`, đối chiếu tĩnh đa động cơ ở `VERIFY` (`_corroborate_hypothesis_static_tools`), ép PoC khi lặp read-only, gọi `CoverageGate` + `VerdictEngine` + `assess_impact_likelihood`/`recommendation_for`. |
| Planner | [`veriagent/core/planner.py`](veriagent/core/planner.py) | Gọi LLM với native tool-calling (`tool_choice="required"` từ lượt đầu), validate kế hoạch (`<= 3` bước ở `HYPOTHESIS`/`VERIFY`), cấm trường `finding_updates`, xử lý 2 meta-tool nội bộ, tự cắt lịch sử và retry 1 lần khi gặp context overflow. |
| ContextManager | [`veriagent/core/context_manager.py`](veriagent/core/context_manager.py) | Lắp prompt 6 tầng L0–L5, sinh L4 tool schema động từ `IToolCatalog`, tự động nạp `ContractContext` (pragma, AST, edges, call_edges), nén output cũ khi chuyển pha, giữ ngân sách ngữ cảnh mặc định `36_000` tokens (khuyến nghị `30k–40k`). |
| Orchestrator | [`veriagent/core/orchestrator.py`](veriagent/core/orchestrator.py) | Cổng thực thi MCP duy nhất: cache `readOnlyHint=true` tách biệt `workspace_epoch` (`src/`/`test/`) và `poc_epoch` (`test/veriagent_poc/`), tái sử dụng cache liên-hypothesis kèm clone `ToolRun` gắn đúng `hypothesis_id`, phát hiện lặp kẹt (`stuck_threshold=2` theo từng `hypothesis_id`), ghi `trace.jsonl`. |
| McpClientHub | [`veriagent/core/mcp_hub.py`](veriagent/core/mcp_hub.py) | MCP client hub duy nhất: đọc `mcp_servers.json`, **phase-aware lazy-start** (không khởi động server không thuộc pha hiện tại), health-check `initialize`, timeout `_meta.veriagent.timeout_s` gửi `notifications/cancelled` + kill process group, auto-restart tối đa 2 lần, namespace `server.tool`. |
| CoverageGate | [`veriagent/core/coverage_gate.py`](veriagent/core/coverage_gate.py) | Dựng Verification Matrix động từ `tools/list`, cưỡng chế thứ tự `stage` 1 → 2 → 3 → 4, công nhận PoC `.t.sol`, cho phép hoàn tất nhanh khi đã tái hiện `L3` hoặc chứng minh guard động (`has_verified_guard_proof`), kiểm tra đủ tool `RECON`. |
| VerdictEngine | [`veriagent/core/verdict_engine.py`](veriagent/core/verdict_engine.py) | Đánh giá tất định `L1`/`L2`/`L3` và trạng thái `CONFIRMED`/`REJECTED`/`UNVERIFIED`; chặn defensive guard test xác nhận nhầm thành `L3`; dựng `AuditFinding`. |
| LLMClient | [`veriagent/llm/client.py`](veriagent/llm/client.py) | `IReasoning` qua `httpx2.AsyncClient`: hỗ trợ `openai_compat` và `anthropic`, prompt caching (`cache_control` cho Anthropic), chiết khấu giá cached input (`0.1×` Anthropic / `0.5×` OpenAI-compat), per-model fallback pricing, retry + backoff + jitter cho `5xx`/`429`/timeout, chuyển sang `fallback_models` khi hết retry hoặc bị content/safety policy block. |
| ProjectStore | [`veriagent/memory/project_store.py`](veriagent/memory/project_store.py) | SQLite 7 bảng (`projects`, `files`, `hypotheses`, `findings`, `evidence`, `tool_runs`, `hypothesis_evidence`), băm `sha256` file `.sol`, đánh dấu `STALE` khi mã nguồn đổi, xuất session snapshot nguyên tử. |
| TraceLogger | [`veriagent/memory/trace_logger.py`](veriagent/memory/trace_logger.py) | Ghi `trace.jsonl` (append-only, thread-safe) và tổng hợp `TraceSummary` (số call, cached call, tokens, cost, latency). |
| ReportGenerator | [`veriagent/report/generator.py`](veriagent/report/generator.py) | Thực thi `IAuditReport`: xuất báo cáo Markdown + JSON nguyên tử (temp-file + `os.replace`), bảng Evidence Cross-Check, nhúng telemetry từ `trace.jsonl`. |
| Interfaces & Taxonomy | [`veriagent/core/interfaces.py`](veriagent/core/interfaces.py), [`veriagent/schemas/taxonomy.py`](veriagent/schemas/taxonomy.py) | Các `Protocol` acyclic (`IAuditControl`, `IApprovalPolicy`, `IToolCatalog`, `IMcpHub`, `IPlanning`, `IActionExecution`, `ICoverageGate`, `IContextAccess`, `IMemoryAccess`, `IReasoning`, `IAuditReport`) và bảng taxonomy 15 loại lỗi, `assess_impact_likelihood`, `recommendation_for`. |

### 2.3 Các tầng prompt (L0–L5)

| Tầng | Nguồn | Nội dung |
| --- | --- | --- |
| `L0` | `veriagent/prompts/l0_role_rules.md` | Vai trò, tường lửa chống prompt-injection trong mã Solidity, cấm LLM tự ghi kết luận. |
| `L1` | `veriagent/prompts/l1_methodology.md` | Phương pháp kiểm toán 5 pha, quy tắc ưu tiên `--scope`, hướng dẫn PoC atomic (`test_contract_code`) & multi-solc (`vm.deployCode`). |
| `L2` | `veriagent/prompts/l2_checklists.md` | Checklist lỗ hổng theo SWC, OWASP Smart Contract Top 10, DASP10. |
| `L3` | `veriagent/prompts/l3_evidence_triage.md` | Quy tắc bằng chứng `L1`/`L2`/`L3`, PoC trung thực, `verify_guard=true`, rubric triage 4 câu hỏi và ma trận `Impact × Likelihood`. |
| `L4` | Động từ `tools/list` | Schema tool MCP được lọc theo pha + 2 meta-tool nội bộ: `propose_hypotheses`, `request_phase_transition`. |
| `L5` | Động từ `ProjectStore` + feedback | `AuditContext` (ContractContext, lịch sử thực thi đã nén, giả thuyết mở, bằng chứng, findings phiên trước, `execution_feedback`, `user_instruction`). |

---

## 3. Vòng đời Audit & Các pha

### 3.1 Các pha (`AuditPhase`)

```mermaid
stateDiagram-v2
    [*] --> SCOPING
    SCOPING --> RECON: deterministic bootstrap (0 LLM) / request_phase_transition
    RECON --> HYPOTHESIS: CoverageGate recon complete hoặc chạm cap (sau khi ép static scan)
    HYPOTHESIS --> VERIFY: có giả thuyết OPEN/STALE (auto-transition sau propose_hypotheses)
    HYPOTHESIS --> REPORT: không có giả thuyết OPEN/STALE
    VERIFY --> REPORT: mọi giả thuyết đã kết luận hoặc đạt max_hypotheses_verified
    REPORT --> [*]
```

| Pha | Mục tiêu | Cơ chế điều khiển bằng code |
| --- | --- | --- |
| `SCOPING` | Liệt kê `.sol`, đọc file trong scope, kiểm tra biên dịch ban đầu | Mặc định chạy **deterministic SCOPING bootstrap** (`0` LLM call, tắt bằng `--no-bootstrap-scoping`) rồi chuyển thẳng sang `RECON`. Nếu tắt bootstrap: chuyển khi LLM gọi `request_phase_transition` hoặc tự chuyển nếu đã chạy `>= 1` bước mà LLM chỉ trả văn bản. |
| `RECON` | Quét toàn dự án: AST, inheritance/call graph, auth/workflows và multi-engine static scan (`slither` + `w3goaudit`) | `CoverageGate.check_recon_phase_complete()` bắt buộc mọi tool có `phase ∋ RECON` đạt `ok`/`not_applicable`. Nếu chạm `max_steps_per_phase[RECON]`, `_ensure_recon_static_scan_before_exit()` tự chạy nốt các static tool chưa chạy rồi chuyển `HYPOTHESIS` và nén lịch sử cũ. |
| `HYPOTHESIS` | Đề xuất giả thuyết kèm `target_location` và `trigger_condition` qua `propose_hypotheses` | Tự chuyển sang `VERIFY` ngay sau khi có `hypothesis_proposals` (nếu không kèm tool step khác) hoặc khi gọi `request_phase_transition`. Nếu không có giả thuyết `OPEN`/`STALE` → chuyển `REPORT`. |
| `VERIFY` | Xác minh từng giả thuyết theo thứ tự `stage` 1 → 2 → 3 → 4 | Khi chọn `active_hyp`, tự động đối chiếu các tool `STATIC` cấp hypothesis bằng `cached_resource_uri` từ `RECON` (`0` LLM call); lọc các tool đã thỏa mãn; đánh giá `CoverageGate` + `VerdictEngine` sau mỗi bước cho đến khi hết giả thuyết hoặc chạm `max_hypotheses_verified`. |
| `REPORT` | Promote giả thuyết đã kết luận thành `AuditFinding` và xuất báo cáo | `AgentLoop.finalize_report()` tính `Impact × Likelihood → Severity`, sinh khuyến nghị SWC/OWASP, lưu vào SQLite và trả `AuditSessionOutput` cho `ReportGenerator`. |

### 3.2 Đối chiếu tĩnh đa động cơ & Chống lặp read-only ở `VERIFY`

- **Tự động đối chiếu tĩnh (`_corroborate_hypothesis_static_tools`):** Khi bắt đầu xác minh một giả thuyết `IN_PROGRESS`, `AgentLoop` tự tìm các tool `VERIFY` có `capability == static` và `read_only_hint == True` (ví dụ `slither.query_findings`, `w3goaudit.query_findings`), truyền `cached_resource_uri` từ lần quét `RECON` của cùng server và gắn `STATIC_ALERT` vào `hypothesis_id` với **0 lượt LLM**. Các static tool đã thỏa mãn trong `CoverageGate` sẽ không gửi thừa cho LLM; bất kỳ static tool nào chưa tự thỏa mãn vẫn hiển thị bình thường để LLM gọi.
- **Ép thực thi PoC khi lặp đọc code:** Trong `VERIFY`, nếu `_verify_non_poc_steps >= 3` hoặc đã viết PoC nhưng chưa chạy (`_pending_poc_path is not None`):
  1. Chèn nhắc nhở `_verify_poc_nudge` vào L5 (khuyến nghị truyền thẳng `test_contract_code` + `hypothesis_id` vào tool chạy test động trong 1 bước).
  2. Lượt kế tiếp chỉ đưa các tool `DYNAMIC`/`FUZZ` có `read_only_hint=False` + `request_phase_transition` cho LLM.
- Tool `STRUCTURE` có `read_only_hint=False` (như `foundry.compile_project`) **không** reset `_verify_non_poc_steps`.

### 3.3 `workspace_epoch`, `poc_epoch` & Cache liên-hypothesis

- `Orchestrator` cache kết quả tool `readOnlyHint=true` theo khóa `(server.tool, args_hash, effective_epoch)`.
- **Tách 2 epoch để bảo toàn cache:**
  - `workspace_epoch` chỉ tăng khi một tool sửa tệp `.sol` trong `src/` hoặc `test/` ngoài thư mục PoC cô lập.
  - `poc_epoch` chỉ tăng khi ghi/sửa tệp trong `test/veriagent_poc/`, nhờ vậy mọi cache đọc/quét trên `src/` **không bị vô hiệu hóa** khi agent sửa PoC nhiều vòng.
- **Tái sử dụng cache giữa các giả thuyết:** Nếu 2 giả thuyết cùng truy vấn một lời gọi read-only giống hệt nhau, `Orchestrator` trả kết quả từ cache (`0 ms`), tạo bản `ToolRun` riêng gắn `hypothesis_id` mới lưu vào `ProjectStore`, và tính phát hiện kẹt (`stuck_threshold=2`) **riêng theo từng `hypothesis_id`** (lần lặp thứ 2 gắn cờ `stuck_detected`, lần thứ 3 chặn bằng `STUCK_DUPLICATE_CALL`).

### 3.4 Ngân sách & điều kiện dừng (`BudgetConfig`)

| Trường | Mặc định | Flag CLI |
| --- | --- | --- |
| `max_steps` | `80` | ✅ `--max-steps` |
| `max_steps_per_phase` | `SCOPING=10, RECON=6, HYPOTHESIS=15, VERIFY=40, REPORT=5` | ✅ `--max-recon-steps`, `--max-verify-steps` *(tự co giãn `max(40, max_steps - max_recon_steps - 15)`)* |
| `max_duration_s` | `1800` | ✅ `--max-duration-s` |
| `max_tokens` | `800_000` | ✅ `--max-tokens` |
| `max_cost_usd` | `5.0` | ✅ `--max-cost` |
| `max_plan_retries` | `3` | — |
| `max_poc_repairs` | `3` | — |
| `max_hypotheses_verified` | `20` | — |

| `termination_reason` | Ý nghĩa | `status` |
| --- | --- | --- |
| `Completed all 5 audit phases` | Hoàn tất cả 5 pha | `COMPLETED` |
| `BUDGET_EXCEEDED: max_steps=…` / `max_duration_s` / `max_tokens` / `max_cost_usd` | Chạm trần ngân sách toàn phiên | `PARTIAL_STOPPED` |
| `PHASE_BUDGET_EXCEEDED: VERIFY >= N` | Chạm trần bước pha `VERIFY` (các pha trước tự chuyển pha khi chạm trần) | `PARTIAL_STOPPED` |
| `NO_PROGRESS_LIMIT` | 3 lượt liên tiếp không thực thi bước, không chuyển pha và không kết luận | `PARTIAL_STOPPED` |
| `REPL session concluded` | Kết thúc phiên REPL qua `/report`, `/quit`, `/exit` | `COMPLETED` |

Khi dừng sớm, các giả thuyết còn mở được đánh dấu `UNVERIFIED` kèm lý do. Riêng khi vượt `max_poc_repairs` ở `VERIFY`, code vẫn kiểm tra `CoverageGate` + `VerdictEngine` trước: nếu đã đủ `L2 + ≥2` động cơ tĩnh hoặc guard proof thì kết luận `CONFIRMED (L2)` / `REJECTED`, ngược lại đánh dấu `UNVERIFIED` (`MAX_POC_REPAIRS_EXCEEDED`).

---

## 4. Mức xác minh, Quy tắc kết luận & Severity

### 4.1 Mức xác minh (`VerificationLevel`) & Quy tắc `VerdictEngine`

| Mức | Tên | Bằng chứng yêu cầu |
| --- | --- | --- |
| `L3` | Reproduced | Foundry exploit PoC (`poc_lint_passed=True`, `passed=True`, `exploit_reproduced!=False`, không phải defensive/guard test) hoặc fuzz counterexample vượt qua PoC Lint. |
| `L2` | Traced | `CODE_TRACE` có `reachable_from_public=True` và `guard_blocks_attack!=True` (ví dụ từ `w3goaudit.get_auth_and_workflows`). |
| `L1` | Rule-matched | `STATIC_ALERT` giao đúng `hypothesis.target_location` với `line_verified=True`. |

| Kết luận (`HypothesisStatus`) | Điều kiện bắt buộc trong [`verdict_engine.py`](veriagent/core/verdict_engine.py) |
| --- | --- |
| `CONFIRMED` | Đã qua `CoverageGate` **và** đạt `L3`, **hoặc** đạt `L2` + `L1` từ `>= 2` động cơ tĩnh độc lập (ví dụ `slither` + `w3goaudit`). |
| `REJECTED` | Đã qua `CoverageGate` **và** có bằng chứng guard/unreachability (`guard_proved=True`, `reverted_at_guard`, `auth_verdict="protected"`, hoặc `reachable_from_public=False`). |
| `UNVERIFIED` | Mọi trường hợp còn lại (chưa đủ `CoverageGate`, hết ngân sách, lỗi biên dịch không phục hồi được, bằng chứng chưa đủ ngưỡng). |

Tập trạng thái giả thuyết: `OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED` (mọi chuyển trạng thái đều kiểm tra qua `validate_hypothesis_transition()`).

### 4.2 Tính `Impact × Likelihood → Severity` & Khuyến nghị

Trong [`veriagent/schemas/taxonomy.py`](veriagent/schemas/taxonomy.py), `assess_impact_likelihood()` tính `(Impact, Likelihood)` tất định theo `VULNERABILITY_DEFAULT_RISK[vuln_type]` và độ chắc chắn xác minh:
- `CONFIRMED (L3)`: giữ nguyên rủi ro chuẩn của loại lỗ hổng (ví dụ `REENTRANCY` → `HIGH × HIGH = CRITICAL`; `UNCHECKED_LOW_LEVEL_CALL` → `MEDIUM × HIGH = HIGH`; `FRONT_RUNNING` / `PRECISION_LOSS` → `MEDIUM × MEDIUM = MEDIUM`; `TIME_MANIPULATION` → `MEDIUM × LOW = LOW`; `SHORT_ADDRESS` → `LOW × LOW = INFORMATIONAL`).
- `CONFIRMED (L2)`: hạ `Likelihood` từ `HIGH` xuống `MEDIUM` (không thổi phồng lên `CRITICAL` khi chưa tái hiện động `L3`).
- `UNVERIFIED`: hạ `Likelihood` đi 1 bậc (`HIGH → MEDIUM`, `MEDIUM → LOW`).
- `recommendation_for()` sinh hướng dẫn vá lỗi cụ thể theo chuẩn SWC/OWASP cho từng loại trong 15 giá trị `VulnerabilityType` gắn kèm vị trí tệp/hàm.

---

## 5. Cài đặt môi trường

### 5.1 Yêu cầu

| Thành phần | Bắt buộc | Ghi chú |
| --- | --- | --- |
| Python `>= 3.11` | ✅ | Đã kiểm thử với Python 3.13 trên Windows. |
| Foundry (`forge`, `cast`, `anvil`) | ✅ cho `foundry` MCP | Cài qua `foundryup`; trên Windows thường nằm tại `%USERPROFILE%\.foundry\bin`. |
| Slither (`slither-analyzer`) + `solc-select` | ✅ cho `slither` MCP | **Không** nằm trong `pyproject.toml`; cài riêng vào môi trường. |
| W3GoAudit (`w3goaudit`) | ✅ cho `w3goaudit` MCP | Binary Go (`github.com/th13vn/w3goaudit/cmd/w3goaudit@latest`); tự dò trong `W3GOAUDIT_BIN`, `PATH`, `GOBIN`, `GOPATH/bin`, `~/go/bin`. |
| `ripgrep` (`rg`) | Tùy chọn | `fs.search_code` tự fallback sang tìm kiếm thuần Python nếu thiếu `rg`. |
| API key LLM | ✅ | OpenAI-compatible hoặc Anthropic hỗ trợ native tool-calling. |

### 5.2 Cài đặt package

Chạy tại thư mục gốc repository (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Dependency trong [`pyproject.toml`](pyproject.toml): `mcp>=1.6.0`, `pydantic>=2.10.0`, `pydantic-settings>=2.7.0`, `python-ulid>=3.0.0`; nhóm `dev`: `pytest>=8.3.0`, `pytest-asyncio>=0.25.0`, `ruff>=0.9.0` (kèm `httpx2`, `python-dotenv` trong môi trường chạy).

### 5.3 Cài đặt công cụ ngoài

```powershell
# 1. Đưa Foundry và Go bin vào PATH của phiên hiện tại
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"

# 2. Cài Slither + solc-select (cài thêm 0.4.26 nếu audit SmartBugs legacy)
pip install slither-analyzer solc-select
solc-select install 0.8.20
solc-select use 0.8.20

# 3. Cài W3GoAudit (cần Go >= 1.22)
go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest

# 4. Xác minh các binary
forge --version
slither --version
solc --version
w3goaudit version
```

---

## 6. Cấu hình LLM & biến môi trường

### 6.1 Biến môi trường được đọc trong mã nguồn

| Biến | Đọc ở | Mặc định | Ý nghĩa |
| --- | --- | --- | --- |
| `VERIAGENT_PROVIDER` | `cli/main.py` | `openai_compat` | `openai_compat` hoặc `anthropic`. |
| `VERIAGENT_MODEL` | `cli/main.py` | `gpt-4o` | Model ID chính (phải hỗ trợ native tool-calling). |
| `VERIAGENT_API_KEY` | `cli/main.py` | — | API key; fallback sang `OPENAI_API_KEY`. |
| `OPENAI_API_KEY` | `cli/main.py` | — | Fallback khi chưa đặt `VERIAGENT_API_KEY`. |
| `VERIAGENT_BASE_URL` | `cli/main.py` | `https://api.openai.com/v1` hoặc `https://api.anthropic.com/v1` | Base URL tùy chỉnh (Gemini OpenAI-compat, OpenRouter, gateway nội bộ…). |
| `VERIAGENT_LLM_TIMEOUT_S` | `cli/main.py` | `90.0` | Timeout HTTP (giây) cho mỗi lượt gọi LLM (bị ghi đè bởi `--llm-timeout-s`). |
| `VERIAGENT_MAX_RETRIES` | `cli/main.py` | `3` | Số lần retry tối đa cho lỗi tạm thời (`5xx`, timeout, `429` rate-limit). |
| `VERIAGENT_FALLBACK_MODELS` | `cli/main.py` | `""` | Danh sách model dự phòng cách nhau bằng dấu `,` khi model chính hết retry do lỗi tạm thời hoặc bị content/safety policy block. |
| `VERIAGENT_INPUT_COST_PER_1M_USD` | `cli/main.py` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M input tokens. |
| `VERIAGENT_OUTPUT_COST_PER_1M_USD` | `cli/main.py` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M output tokens. |
| `VERIAGENT_FORGE_STD_PATH` | `cli/workspace.py` | Tự tìm local hoặc sinh bản `minimal_offline` | Đường dẫn thư mục `forge-std` để copy offline khi auto-scaffold. |
| `W3GOAUDIT_BIN` | `mcp_servers/w3goaudit_server.py` | Tự tìm trong `PATH`, `GOBIN`, `GOPATH/bin`, `~/go/bin` | Đường dẫn tường minh tới binary `w3goaudit(.exe)`. |
| `GOBIN` / `GOPATH` | `mcp_servers/w3goaudit_server.py` | — | Thư mục phụ để `w3goaudit_server` tự dò binary khi chưa thêm vào `PATH`. |
| `VERIAGENT_WORKSPACE_ROOT` | `mcp_servers/common.py` | Do `McpClientHub` tự đặt | Fallback root khi MCP client không cung cấp `roots/list`. |
| `VERIAGENT_ARTIFACTS_DIR` | `mcp_servers/common.py` | `.veriagent/artifacts` | Nơi lưu output lớn (`veriagent://runs/<id>/<name>`). |
| `FOUNDRY_FFI` | `mcp_servers.json`, `foundry_server.py` | `false` | Luôn bị cưỡng chế `false` khi chạy `forge`. |

> [!NOTE]
> `veriagent/cli/main.py` **tự động nạp file `.env`** bằng `python-dotenv` (`override=False`), nên các biến đặt trực tiếp trong phiên shell hiện tại (`$env:...`) luôn được ưu tiên cao hơn `.env`. Tham khảo mẫu tại [`.env.example`](.env.example).

### 6.2 Ví dụ `.env` (Primary + Fallback LLM)

```dotenv
VERIAGENT_PROVIDER=openai_compat
VERIAGENT_BASE_URL=https://api.modelapi.vn/v1
VERIAGENT_API_KEY=sk-...
VERIAGENT_MODEL=gpt-6.2-astra
VERIAGENT_MAX_RETRIES=1
VERIAGENT_FALLBACK_MODELS=gpt-5.6-terra,gpt-6.1-terra,gpt-5.6-luna,gpt-6-astra

# Tùy chọn timeout & ghi đè đơn giá token
# VERIAGENT_LLM_TIMEOUT_S=90.0
# VERIAGENT_INPUT_COST_PER_1M_USD=2.0
# VERIAGENT_OUTPUT_COST_PER_1M_USD=8.0
```

### 6.3 Hành vi chi tiết của `LLMClient`

- Cấu hình mặc định (`LlmConfig`): `temperature=0.0`, `max_tokens=4096`, `timeout_s=90.0`, `max_retries=3`, `base_backoff_s=1.0`, `max_backoff_s=8.0`, `jitter_ratio=0.2`.
- Retry có exponential backoff + jitter cho HTTP `500`/`502`/`503`/`504`, `TransportError`, `TimeoutException` (mở kết nối mới kèm `connection: close` mỗi lần thử và rút gọn trang HTML lỗi gateway).
- Xử lý HTTP `429`: parse `Please retry in Xs` / `"retryDelay"` / header `retry-after` cho rate-limit tạm thời; **dừng ngay không retry** khi hết quota/billing (`insufficient_quota`, `billing_hard_limit`…).
- Hỗ trợ chuyển sang `VERIAGENT_FALLBACK_MODELS` (kèm tra đơn giá riêng cho từng fallback model qua `fallback_pricing_per_1m_usd`) khi model chính hết lượt retry lỗi tạm thời **hoặc** bị từ chối bởi content/safety filter (`400`/`403`/`422`).
- Tự gắn `cache_control: {"type": "ephemeral"}` cho system prompt và tool cuối khi dùng provider `anthropic`, và tính chiết khấu chi phí cached input (`0.1×` cho Anthropic, `0.5×` cho OpenAI-compat).
- Mã hóa tên tool `server.tool` ↔ `server__tool`, làm sạch JSON Schema theo provider, và gắn cờ `context_overflow=True` trên HTTP `400`/`413` để `Planner` retry không lịch sử.

---

## 7. Sử dụng CLI & Chế độ REPL

CLI được chạy qua module Python (chưa đăng ký entry point console script toàn cục):

```powershell
.\.venv\Scripts\python.exe -m veriagent.cli.main audit <target> [options]
```

### 7.1 Tham số lệnh `audit`

| Tham số | Mặc định | Mô tả |
| --- | --- | --- |
| `target` | — | Đường dẫn file `.sol` đơn lẻ hoặc thư mục dự án. Luôn được copy sang `.veriagent/workspaces/<audit_id>/workspace/` và tự scaffold Foundry nếu cần. |
| `--mode` | `autonomous` | `autonomous` hoặc `repl`. |
| `--scope` | `[]` | Danh sách file/contract ưu tiên đọc, đề xuất và xác minh trước. |
| `--objective` | `Comprehensive smart contract security audit` | Mục tiêu kiểm toán đưa vào prompt. |
| `--max-steps` | `80` | Tổng số bước tối đa toàn phiên (`BudgetConfig.max_steps`). |
| `--max-recon-steps` | `6` | Số bước tối đa pha `RECON` trước khi chuyển pha. |
| `--max-verify-steps` | Tự co giãn (`min 40`) | Số bước tối đa pha `VERIFY` (mặc định `max(40, max_steps - max_recon_steps - 15)`). |
| `--no-bootstrap-scoping` | `False` | Tắt deterministic `SCOPING` bootstrap và giao pha `SCOPING` cho LLM. |
| `--no-build-cache` | `False` | Tắt tái sử dụng build cache Foundry tại `.veriagent/build_cache/`. |
| `--max-tokens` | `800000` | Trần tổng token LLM cho toàn phiên. |
| `--max-duration-s` | `1800` | Thời gian chạy tối đa (giây). |
| `--max-cost` | `5.0` | Trần chi phí ước tính (USD). |
| `--llm-timeout-s` | `$VERIAGENT_LLM_TIMEOUT_S` hoặc `90.0` | Timeout HTTP (giây) cho mỗi lời gọi LLM API. |
| `--model` | `$VERIAGENT_MODEL` hoặc `gpt-4o` | Model ID chính. |
| `--provider` | `$VERIAGENT_PROVIDER` hoặc `openai_compat` | `openai_compat` hoặc `anthropic`. |
| `--input-cost-per-1m` | Bảng giá hoặc env | Ghi đè đơn giá USD / 1M input tokens. |
| `--output-cost-per-1m` | Bảng giá hoặc env | Ghi đè đơn giá USD / 1M output tokens. |
| `--mcp-config` | `mcp_servers.json` | File cấu hình registry MCP server. |
| `--db` | `memory/project_store.sqlite` | Đường dẫn SQLite `ProjectStore`. |
| `--report-dir` | `.veriagent/workspaces/<audit_id>/reports` | Thư mục xuất báo cáo. |
| `--report-formats` | `markdown json` | Một hoặc nhiều định dạng: `markdown`, `md`, `json`. |

### 7.2 Ví dụ lệnh `autonomous`

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"

# 1. Kiểm toán file .sol đơn lẻ (SmartBugs)
.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode autonomous `
  --max-steps 45 `
  --max-recon-steps 6 `
  --max-tokens 300000 `
  --max-duration-s 600 `
  --max-cost 1.0 `
  --report-formats markdown json

# 2. Kiểm toán dự án DeFi có ưu tiên phạm vi (--scope)
.\.venv\Scripts\python.exe -m veriagent.cli.main audit path\to\foundry_project `
  --mode autonomous `
  --scope src/WellUpgradeable.sol `
  --objective "Audit upgrade authorization and initializer security" `
  --max-steps 80 `
  --max-tokens 800000 `
  --max-cost 3.0 `
  --report-formats markdown json
```

### 7.3 Chế độ tương tác REPL (`--mode repl`)

Trong chế độ `repl`, `ReplApprovalPolicy` tự động phê duyệt các tool read-only (`readOnlyHint=true`) và dừng hỏi trước mọi tool có side-effect (`foundry.compile_project`, `fs.write_poc`, `foundry.run_test`, `foundry.run_fuzz_invariant`):

```text
[REPL Gate] Execute side-effect tool 'foundry.run_test' (...)? [y/n]:
```

- Nhập `y` / `yes`: cho phép thực thi.
- Nhập `n` / `no` hoặc `n: <lý do>`: chặn bước (`DENIED`), không thực thi tool và nạp lý do vào `execution_feedback` để `Planner` lập kế hoạch thay thế ở lượt kế tiếp.

| Lệnh | Mô tả |
| --- | --- |
| `/scope [file...]` | Xem hoặc đặt scope ưu tiên rồi chạy 1 lượt lập kế hoạch ở pha hiện tại. |
| `/hypo` hoặc `/hypo list` | Liệt kê giả thuyết trong `ProjectStore` kèm trạng thái (`OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`). |
| `/hypo add <VULN_TYPE> <file> [function] -- <trigger>` | Thêm giả thuyết thủ công (hệ thống tự sinh ID `HYP-...`). |
| `/verify <hypothesis_id>` | Đồng bộ hash file `.sol`, chuyển sang `VERIFY` và chạy 1 lượt xác minh cho giả thuyết chỉ định. |
| `/run <server.tool> <json_args>` | Gọi trực tiếp một MCP tool qua `Orchestrator` (qua cổng duyệt `[REPL Gate]` nếu có side-effect, lưu `ToolRun`, `Evidence` và `trace.jsonl`). |
| `/status` | Đồng bộ hash `.sol`, hiển thị `phase`, `executed_steps`, `workspace_epoch`, `tokens`, `cost`, số giả thuyết `stale` và chi tiết `CoverageGate`. |
| `<chỉ dẫn tự do>` | Chuỗi không bắt đầu bằng `/` gửi trực tiếp vào `PlanningRequest.user_instruction` để chạy 1 lượt agent. |
| `/report` | Đồng bộ hash `.sol`, chốt báo cáo Markdown + JSON và thoát REPL. |
| `/quit`, `/exit` | Thoát phiên REPL (vẫn chốt tổng kết phiên). |

**Xử lý `STALE` giữa các phiên:** Khi chạy lại trên cùng `--db` sau khi tệp `.sol` đã chỉnh sửa (hoặc khi `/status` / `/hypo` / `/verify` phát hiện thay đổi mã băm `sha256` trong workspace), `ProjectStore.sync_project_files()` tự động giữ nguyên các finding ở tệp không đổi, chuyển giả thuyết liên quan sang `STALE` và tăng `workspace_epoch`; khi chạy `/verify <HYP-...>`, `CoverageGate` buộc xác minh lại hoàn toàn với `REVERIFY_AFTER_STALE` thay vì dùng bằng chứng cũ.

`VULN_TYPE` hợp lệ (`VulnerabilityType`): `REENTRANCY`, `ACCESS_CONTROL`, `ARITHMETIC`, `UNCHECKED_LOW_LEVEL_CALL`, `ORACLE_MANIPULATION`, `FLASH_LOAN`, `DENIAL_OF_SERVICE`, `FRONT_RUNNING`, `BAD_RANDOMNESS`, `TIME_MANIPULATION`, `SHORT_ADDRESS`, `SIGNATURE_REPLAY`, `PROXY_STORAGE_COLLISION`, `PRECISION_LOSS`, `LOGIC_ERROR`.

```powershell
# Chạy thử REPL trên hợp đồng mẫu SmartBugs
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"
solc-select install 0.4.26
solc-select use 0.4.26

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode repl `
  --db .veriagent\smartbugs_repl.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-formats markdown json
```

```text
veriagent[SCOPING]> /scope src/simple_dao.sol
veriagent[SCOPING]> /hypo add REENTRANCY src/simple_dao.sol withdraw -- External call before credit decrement
veriagent[SCOPING]> /hypo list
veriagent[SCOPING]> /verify <HYP-...>
# Khi hiện [REPL Gate] -> gõ y để duyệt hoặc n: <lý do> để kiểm chứng DENIED re-plan
veriagent[VERIFY]> /status
veriagent[VERIFY]> /report
```

Kiểm thử REPL tự động offline (không tốn API key):

```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_repl_e2e.py tests/cli/test_mode_controller_repl.py -v
```

---

## 8. Chạy Smoke Test End-to-End

Hướng dẫn từng bước chi tiết xem tại [`docs/howtorun.md`](docs/howtorun.md). Với [`mcp_servers.json`](mcp_servers.json) mặc định hiện đã cấu hình sẵn 4 server hoạt động (`fs`, `slither`, `w3goaudit`, `foundry` ở trạng thái `"enabled": true`; `ocr`, `onchain`, `echidna` ở trạng thái `"enabled": false`), bạn có thể chạy thẳng mà **không cần tạo file cấu hình smoke riêng**:

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"
solc-select use 0.4.26

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode autonomous `
  --db .veriagent\smoke_simple_dao.sqlite `
  --max-steps 45 `
  --max-recon-steps 6 `
  --max-cost 1.0 `
  --report-formats markdown json
```

Kỳ vọng: CLI tự copy & auto-scaffold offline, chạy `SCOPING` bootstrap (`0` LLM call), quét đa động cơ (`slither` + `w3goaudit`), phát hiện & tái hiện PoC mức **`L3 CONFIRMED`** cho `REENTRANCY` (`CRITICAL`) và `UNCHECKED_LOW_LEVEL_CALL` (`HIGH`) tại `SimpleDAO.withdraw`.

---

## 9. Đọc kết quả đầu ra

### 9.1 Output JSON trên `stdout`

CLI in JSON của `AuditSessionOutput` kèm khóa `"reports"`:

```json
{
  "audit_id": "AUD-01...",
  "status": "COMPLETED | PARTIAL_STOPPED | FAILED",
  "termination_reason": "Completed all 5 audit phases",
  "findings": [ ... ],
  "evidence_records": [ ... ],
  "execution_summary": {
    "executed_steps": 16,
    "phase_steps": { "SCOPING": 3, "RECON": 6, "VERIFY": 7 },
    "workspace_epoch": 0,
    "total_tokens": 48535,
    "total_cost_usd": 0.09159775,
    "verified_count": 2,
    "unverified_hypotheses": [],
    "workspace_dir": "...",
    "scaffolded": true,
    "forge_std_mode": "vendored_copy | minimal_offline | existing",
    "build_cache_hit": true
  },
  "reports": { "markdown": "...", "json": "..." }
}
```

### 9.2 Vị trí các artefact sinh ra

| Artefact | Vị trí |
| --- | --- |
| Báo cáo Markdown | `<report-dir>/<audit_id>_report.md` |
| Báo cáo JSON | `<report-dir>/<audit_id>_report.json` |
| Nhật ký truy vết LLM/MCP | `.veriagent/workspaces/<audit_id>/trace.jsonl` |
| Workspace cô lập | `.veriagent/workspaces/<audit_id>/workspace/` |
| Build cache Foundry dùng lại giữa các phiên | `.veriagent/build_cache/<fingerprint>/` |
| SQLite `ProjectStore` | Giá trị `--db` (mặc định `memory/project_store.sqlite`) |
| PoC do agent sinh | `.veriagent/workspaces/<audit_id>/workspace/test/veriagent_poc/PoC_<hypothesis_id>.t.sol` |
| Output lớn của MCP (trace `forge`, JSON `slither`/`w3goaudit`) | Truy cập qua URI `veriagent://runs/<run_id>/<name>` kèm mã băm `sha256` |

### 9.3 Nội dung báo cáo & đọc nhanh `trace.jsonl`

Báo cáo từ `ReportGenerator` gồm: thống kê theo `VerificationLevel` (`L3`/`L2`/`L1`) & `Severity`, chi tiết từng finding (`hypothesis_id`, chuẩn SWC/OWASP/DASP, `Impact × Likelihood`, vị trí, mô tả, khuyến nghị SWC/OWASP, giới hạn), bảng **Evidence Cross-Check** (đánh dấu `MISSING` nếu thiếu evidence), và mục **Telemetry & Cost** tổng hợp từ `trace.jsonl`.

```powershell
$trace = Get-ChildItem .veriagent\workspaces\*\trace.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content $trace | ConvertFrom-Json | Select-Object event_type, phase, model, full_tool_name, status, cached, error_code, input_tokens, output_tokens, latency_ms, duration_ms | Format-Table
```

---

## 10. Danh mục MCP server & tool

Metadata bên dưới được khai báo bằng `veriagent_meta(...)` và `ToolAnnotations` trong từng server và được `McpClientHub` nạp động từ `tools/list` theo [`mcp_servers.json`](mcp_servers.json).

### `fs` — [`veriagent/mcp_servers/fs_server.py`](veriagent/mcp_servers/fs_server.py) (`enabled: true`, phases: `SCOPING, RECON, HYPOTHESIS, VERIFY`)

| Tool | Phases | Capability | Stage | readOnly | Timeout |
| --- | --- | --- | --- | --- | --- |
| `fs.list_project` | SCOPING, RECON | `structure` | 1 | ✅ | 30s |
| `fs.read_file` | SCOPING, RECON, HYPOTHESIS, VERIFY | `structure` | 1 | ✅ | 30s |
| `fs.search_code` | RECON, HYPOTHESIS, VERIFY | `structure` | 1 | ✅ | 30s |
| `fs.find_symbol` | RECON, HYPOTHESIS, VERIFY | `structure` | 1 | ✅ | 30s |
| `fs.write_poc` | VERIFY | `dynamic` | 3 | ❌ | 30s |

### `slither` — [`veriagent/mcp_servers/slither_server.py`](veriagent/mcp_servers/slither_server.py) (`enabled: true`, phases: `RECON, VERIFY`)

| Tool | Phases | Capability | Stage | readOnly | Timeout |
| --- | --- | --- | --- | --- | --- |
| `slither.get_ast` | RECON, VERIFY | `structure` | 1 | ✅ | 60s |
| `slither.get_inheritance_graph` | RECON, VERIFY | `structure` | 1 | ✅ | 60s |
| `slither.get_call_graph` | RECON, VERIFY | `structure` | 1 | ✅ | 90s |
| `slither.run_detectors` | RECON | `static` | 2 | ✅ | 180s |
| `slither.query_findings` | VERIFY | `static` | 2 | ✅ *(tự động đối chiếu với `cached_resource_uri` từ `RECON`)* | 60s |

### `w3goaudit` — [`veriagent/mcp_servers/w3goaudit_server.py`](veriagent/mcp_servers/w3goaudit_server.py) (`enabled: true`, phases: `RECON, VERIFY`)

| Tool | Phases | Capability | Stage | readOnly | Timeout |
| --- | --- | --- | --- | --- | --- |
| `w3goaudit.get_auth_and_workflows` | RECON, VERIFY | `structure` | 1 | ✅ *(xuất `auth_verdict`, `reachable_from_public`, `guard_proved`, workflow flows)* | 90s |
| `w3goaudit.run_scan` | RECON | `static` | 2 | ✅ *(20 template WQL tích hợp, ưu tiên `scope_files`, trích `via` & `fix_here`)* | 120s |
| `w3goaudit.query_findings` | VERIFY | `static` | 2 | ✅ *(tự động đối chiếu với `cached_resource_uri` từ `RECON`)* | 60s |

### `foundry` — [`veriagent/mcp_servers/foundry_server.py`](veriagent/mcp_servers/foundry_server.py) (`enabled: true`, phases: `SCOPING, HYPOTHESIS, VERIFY`)

| Tool | Phases | Capability | Stage | readOnly | Timeout |
| --- | --- | --- | --- | --- | --- |
| `foundry.compile_project` | SCOPING, VERIFY | `structure` | 1 | ❌ | 120s |
| `foundry.get_storage_layout` | HYPOTHESIS, VERIFY | `structure` | 1 | ✅ | 60s |
| `foundry.run_test` | VERIFY | `dynamic` | 3 | ❌ | 90s |
| `foundry.run_fuzz_invariant` | VERIFY | `fuzz` | 3 | ❌ | 180s |

`foundry.run_test` hỗ trợ truyền trực tiếp `test_contract_code` + `hypothesis_id` để ghi nguyên tử vào `test/veriagent_poc/PoC_<id>.t.sol`, chạy PoC Lint ([`poc_lint.py`](veriagent/mcp_servers/poc_lint.py)), rồi chạy `forge test --match-path <file> -vvvv --json` với `FOUNDRY_FFI=false`, `FOUNDRY_FS_PERMISSIONS=[]`. Chế độ `verify_guard=true` cho phép chạy test chứng minh guard (`vm.expectRevert`) ghi nhận `guard_proved=True` → `REJECTED` (không bao giờ đánh dấu nhầm là `L3 CONFIRMED`). Nếu Forge không khớp bài test nào, server trả lỗi `NO_TESTS_MATCHED` (`is_error=True`).

### Bảo vệ sandbox chung

[`veriagent/mcp_servers/common.py`](veriagent/mcp_servers/common.py) cung cấp `resolve_within_roots` (chặn path traversal ra ngoài MCP `roots` → `SANDBOX_VIOLATION`), `run_subprocess_isolated` (hủy toàn bộ cây tiến trình khi timeout), và `ArtifactStore` (lưu output lớn kèm `sha256`).

---

## 11. Cấu trúc thư mục

```text
.
├── AGENTS.md                    # Quy tắc kiến trúc & lệnh kiểm tra cho contributor/agent
├── .env.example                 # Mẫu biến môi trường LLM (primary + fallback)
├── mcp_servers.json             # Registry MCP server qua stdio
├── pyproject.toml               # Metadata package, dependency, cấu hình pytest/ruff
├── topic.md                     # Yêu cầu đề tài
├── docs/
│   ├── ADR-v2-accepted.md       # Quyết định kiến trúc D1–D14 (nguồn chân lý)
│   ├── barem.md                 # Tiêu chí tham chiếu cố định
│   ├── howtorun.md              # Hướng dẫn chạy thực tế End-to-End (autonomous & REPL)
│   └── plan.md                  # Kế hoạch Giai đoạn 1 (lịch sử — Superseded)
├── diagram/                     # Sơ đồ draw.io (agent_core.xml, system_component.xml)
├── Report/                      # Báo cáo luận văn (LaTeX)
├── benchmark/                   # Báo cáo đối sánh benchmark baseline
├── samples/smartbugs/simple_dao.sol
├── veriagent/
│   ├── cli/                     # main.py, workspace.py, mode_controller.py, policies.py
│   ├── core/                    # agent_loop, planner, context_manager, orchestrator,
│   │                            # mcp_hub, coverage_gate, verdict_engine, interfaces
│   ├── llm/                     # client.py (LLMClient, LlmConfig, LlmProviderFormat)
│   ├── mcp_servers/             # common.py, fs_server.py, slither_server.py,
│   │                            # w3goaudit_server.py, foundry_server.py, poc_lint.py
│   ├── memory/                  # project_store.py (SQLite), trace_logger.py
│   ├── prompts/                 # l0_role_rules.md … l3_evidence_triage.md
│   ├── report/                  # generator.py (ReportGenerator)
│   ├── eval/                    # datasets/, baselines/, matcher.py, metrics.py
│   └── schemas/                 # budget, entities, execution, ids, planning, taxonomy
└── tests/
    ├── cli/  core/  eval/  integration/  llm/
    ├── mcp_servers/  memory/  report/  schemas/
    ├── fixtures/                # vulnerable_vault.sol, poc_samples/, dummy_mcp_server.py
    └── test_smoke.py
```

Thư mục sinh ra khi chạy (đã loại trừ trong `.gitignore`): `.veriagent/` (workspaces, build cache, artifacts), `memory/` (SQLite mặc định), `.venv/`.

---

## 12. Phát triển & Mở rộng

### 12.1 Kiểm thử & lint

```powershell
# Toàn bộ test suite (129 tests)
.\.venv\Scripts\python.exe -m pytest -v

# Theo nhóm
.\.venv\Scripts\python.exe -m pytest tests/schemas tests/core/test_interfaces.py
.\.venv\Scripts\python.exe -m pytest tests/llm tests/core tests/cli tests/integration/test_agent_loop_e2e.py -v
.\.venv\Scripts\python.exe -m pytest tests/core/test_mcp_hub.py tests/mcp_servers -v
.\.venv\Scripts\python.exe -m pytest tests/memory -v
.\.venv\Scripts\python.exe -m pytest tests/report tests/eval -v
.\.venv\Scripts\python.exe -m pytest tests/integration/test_walking_skeleton.py -v

# Lint & format (line-length = 100)
.\.venv\Scripts\ruff.exe check veriagent tests
.\.venv\Scripts\ruff.exe format --check veriagent tests
```

> [!NOTE]
> `tests/integration/test_walking_skeleton.py` và `tests/mcp_servers/test_w3goaudit_server.py` khởi động MCP server thật qua `stdio` (tự skip các kiểm tra binary ngoài nếu thiếu `slither`/`forge`/`w3goaudit` trong môi trường).

### 12.2 Thêm MCP server / tool mới (Open-Closed Core)

Theo ADR D2/D14, thêm server mới **không cần sửa bất kỳ dòng nào trong `veriagent/core/`**:

1. Tạo server dùng `MCPServer` (`mcp.server.mcpserver`, tham khảo [`w3goaudit_server.py`](veriagent/mcp_servers/w3goaudit_server.py) hoặc [`fs_server.py`](veriagent/mcp_servers/fs_server.py)) và khai báo `annotations` + `meta=veriagent_meta(...)`.
2. Xác thực mọi đường dẫn bằng `resolve_within_roots(...)`, trả `{"status": "not_applicable", "reason": ...}` khi không áp dụng, dùng `is_error=True` cho business error, và offload dữ liệu lớn qua `ArtifactStore`.
3. Đăng ký server trong [`mcp_servers.json`](mcp_servers.json) kèm danh sách `"phases"` để hỗ trợ phase-aware lazy-start.
4. Viết test qua `McpClientHub` rồi chạy `pytest` + `ruff`, xác nhận `tests/core/test_no_hardcoded_tools.py` pass.

Giá trị hợp lệ: `capability ∈ {structure, static, dynamic, fuzz, onchain}`, `stage ∈ {1, 2, 3, 4}`. Tool thiếu `_meta.veriagent` sẽ bị `McpClientHub` từ chối khi nạp `tools/list`.

---

## 13. Evaluation Harness

Gói [`veriagent/eval/`](veriagent/eval/) phục vụ đánh giá thực nghiệm định lượng (ADR D8):

| Module | Nội dung |
| --- | --- |
| `datasets/` | `BenchmarkCase`, `GroundTruthBug`, bộ nạp `load_smartbugs_curated`, `load_damn_vulnerable_defi`, `load_public_audit_manifest`, và `normalize_category` (hỗ trợ nhãn DASP/SWC và detector ID của Slither/W3GoAudit). |
| `matcher.py` | `match_findings`: đối sánh 1–1 tham lam theo ưu tiên `function` > `line_range` (± `line_tolerance`) > `file_contract`. |
| `baselines/chat_only.py` | `ChatOnlyBaseline`: chạy cùng LLM với `tools=[]` (không công cụ). |
| `baselines/manual_tools.py` | `ManualToolsBaseline`: khám phá động các tool `STATIC` ở pha `RECON` (`run_detectors`, `run_scan`) và `FUZZ` read-only từ `IMcpHub.list_tools()`, truyền `target_path` và trích xuất cấu trúc lồng `location`/`detector`. |
| `metrics.py` | `compute_run_metrics`, `evaluate_session_output`, `evaluate_baseline_results`, `aggregate_runs` (ép `N >= 3`, xuất `mean ± std`), `AblationConfig(disable_coverage_gate, disable_poc_verification)`, `format_comparison_markdown`. |

> [!NOTE]
> `veriagent/eval/` hiện hoạt động dưới dạng thư viện Python (chưa có subcommand CLI riêng) và đã được kiểm thử đầy đủ trong `tests/eval/`.

---

## 14. Trạng thái hiện tại & Giới hạn đã biết

| Hạng mục | Trạng thái |
| --- | --- |
| `fs`, `slither`, `w3goaudit`, `foundry` MCP server (+ PoC Lint) | ✅ Đã triển khai, bật sẵn trong `mcp_servers.json` và có test (unit + `stdio`). |
| AgentCore 5 pha (`SCOPING` bootstrap, `RECON` gate, `VERIFY` multi-engine static corroboration, `CoverageGate`, `VerdictEngine`, taxonomy severity/recommendation) | ✅ Đã triển khai & có test. |
| Cô lập workspace + auto-scaffold `.sol` offline + content-addressed Foundry build cache | ✅ Đã triển khai & có test (`veriagent/cli/workspace.py`). |
| Tự nạp `.env`, bảng đơn giá + fallback pricing + prompt cache discount + `VERIAGENT_FALLBACK_MODELS` | ✅ Đã triển khai & có test (`veriagent/cli/main.py`, `veriagent/llm/client.py`). |
| `ocr`, `onchain` MCP server | ⏳ Khai báo `enabled: false` trong `mcp_servers.json`; chưa tạo module. |
| `echidna` reference plugin (`plugins/template_mcp_server/`) | ⏳ Khai báo `enabled: false` trong `mcp_servers.json`; thư mục `plugins/` chưa tạo. |
| Console script `veriagent` & CLI subcommand `eval` | ⏳ Chưa đăng ký; chạy qua `python -m veriagent.cli.main audit`. |
| Lớp `app/` (UI/API) | ⏳ Dự kiến trong tương lai. |

---

## 15. Xử lý sự cố

| Triệu chứng | Nguyên nhân / Cách xử lý |
| --- | --- |
| `W3GOAUDIT_NOT_FOUND` | Chưa cài `w3goaudit` hoặc không tìm thấy binary. Cài bằng `go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest`, thêm `$env:USERPROFILE\go\bin` vào `PATH` hoặc đặt biến `W3GOAUDIT_BIN`. |
| HTTP `401` / thiếu API key | Chưa tạo `.env` hoặc sai tên biến (CLI đọc `VERIAGENT_API_KEY`, fallback sang `OPENAI_API_KEY`). |
| HTTP `429` / `502` / `503` | `LLMClient` tự backoff/retry theo `Please retry in Xs` và chuyển sang `VERIAGENT_FALLBACK_MODELS` nếu đã cấu hình; nếu báo hết quota/billing thì cần nạp gói hoặc đổi key. |
| `FORGE_UNAVAILABLE` | `forge` chưa có trong `PATH`: `$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"`. |
| Slither `InvalidCompilation` | Phiên bản `solc` không khớp pragma hợp đồng: kiểm tra `solc --version` và chạy `solc-select use <version>`. |
| `POC_LINT_FAILED` | PoC dùng cheatcode bị cấm (`vm.store`/`vm.etch`/`vm.ffi`/privileged `vm.prank`), thiếu gọi hàm mục tiêu/assert, hoặc viết test phòng thủ mà không đặt `verify_guard=true`. |
| `NO_TESTS_MATCHED` | `forge test` biên dịch xong nhưng khớp 0 hàm `test*()` (thường do sai `match_test` hoặc tên hàm không bắt đầu bằng `test`). |
| `PHASE_BUDGET_EXCEEDED: VERIFY >= N` / `UNVERIFIED` | Tăng `--max-steps` / `--max-verify-steps`; đọc `trace.jsonl` để xem nguyên nhân lỗi biên dịch hoặc lint PoC. |
| `STUCK_DUPLICATE_CALL` | Gọi cùng tool + cùng tham số `>= 3` lần trong cùng `effective_epoch` trên cùng giả thuyết; agent sẽ nhận phản hồi để đổi hành động. |

---

## 16. Tài liệu liên quan

- [`docs/ADR-v2-accepted.md`](docs/ADR-v2-accepted.md) — Quyết định kiến trúc đã chấp thuận (D1–D14, nguồn chân lý cao nhất).
- [`AGENTS.md`](AGENTS.md) — Quy tắc lập trình và kiểm tra bắt buộc.
- [`docs/howtorun.md`](docs/howtorun.md) — Hướng dẫn chạy End-to-End (Autonomous & REPL).
- [`docs/plan.md`](docs/plan.md) — Kế hoạch Giai đoạn 1 (tài liệu lịch sử, đã `Superseded`).
- [`topic.md`](topic.md) — Yêu cầu đề tài và phạm vi thực nghiệm.
- `Report/Contents/Chapter3/`, `diagram/` — Tài liệu thiết kế trong báo cáo (nếu mâu thuẫn, luôn tuân theo `docs/ADR-v2-accepted.md`).
