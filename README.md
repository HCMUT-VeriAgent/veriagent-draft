# VeriAgent

> **Evidence-first Agentic Smart Contract Security Audit Assistant over MCP**
> Phiên bản package: `0.1.0` · Python `>= 3.11` · Kiến trúc tuân theo [`docs/ADR-v2-accepted.md`](docs/ADR-v2-accepted.md) (D1–D14)

VeriAgent là trợ lý kiểm toán bảo mật hợp đồng thông minh (Solidity) dạng **agentic**: một LLM đóng vai trò lập kế hoạch, nhưng **mọi công cụ kiểm toán đều chạy trong các MCP server cô lập qua `stdio`**, và **mọi kết luận (`CONFIRMED` / `REJECTED` / `UNVERIFIED`) đều do code tính toán tất định** từ `ToolRun` + `Evidence` — LLM không bao giờ được tự gán kết luận.

---

## Mục lục

1. [Tổng quan & Nguyên tắc thiết kế](#1-tổng-quan--nguyên-tắc-thiết-kế)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Vòng đời Audit & Các pha](#3-vòng-đời-audit--các-pha)
4. [Mức xác minh & Quy tắc kết luận](#4-mức-xác-minh--quy-tắc-kết-luận)
5. [Cài đặt môi trường](#5-cài-đặt-môi-trường)
6. [Cấu hình LLM & biến môi trường](#6-cấu-hình-llm--biến-môi-trường)
7. [Sử dụng CLI](#7-sử-dụng-cli)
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

VeriAgent kết hợp **phân tích tĩnh** (Slither), **kiểm thử động / fuzzing** (Foundry `forge test`), và **khám phá mã nguồn** (filesystem MCP) trong một vòng lặp *Plan → Act → Observe → Reflect*, đồng thời lưu toàn bộ trạng thái/bằng chứng vào SQLite để hỗ trợ audit tăng dần qua nhiều phiên.

| Nguyên tắc | Mô tả | ADR |
| --- | --- | --- |
| **MCP-only tool execution** | Mọi tool chạy trong MCP server riêng qua `stdio` JSON-RPC (`initialize → tools/list → tools/call`). Không có adapter gọi `slither`/`forge` trực tiếp trong core. | D1, D14 |
| **Open-Closed core** | `veriagent/core/` **không hard-code** tên tool/server. Pha, capability, stage, timeout đều đọc từ `_meta.veriagent` trong `tools/list`. Được kiểm tra tự động bởi `tests/core/test_no_hardcoded_tools.py`. | D2, D5 |
| **Coverage Gate** | Không giả thuyết nào được kết luận khi chưa qua `CoverageGate` (đủ tool theo capability, đúng thứ tự `stage`, `target_location` giao nhau). | D2, D4 |
| **Code-owned verdict** | `VerdictEngine` tính `verification_level` (`L1`/`L2`/`L3`) và trạng thái cuối. LLM chỉ đề xuất giả thuyết và tham số tool. | D3, D11 |
| **PoC Lint** | Foundry MCP server chặn PoC gian lận (`vm.store`, `vm.etch`, `vm.ffi`, `vm.prank` giả mạo `owner`/`admin`…) **trước khi** chạy `forge test`. | D3 |
| **Observability** | Mọi LLM call và MCP call được ghi vào `trace.jsonl` (model, `temperature=0.0`, tokens, latency, `args_hash`, status…). | D13 |

---

## 2. Kiến trúc hệ thống

### 2.1 Sơ đồ thành phần & luồng thực thi

```mermaid
flowchart TD
    CLI["CLI: veriagent.cli.main audit"] --> MC["ModeController (AUTONOMOUS / REPL)"]
    CLI --> RG["ReportGenerator (Markdown + JSON)"]
    MC --> AL["AgentLoop (5-phase FSM, Reflect rule-based)"]
    MC -->|"/run"| ORC

    AL --> PL["Planner (IPlanning)"]
    PL --> CM["ContextManager (L0-L5 prompt, token budget)"]
    PL --> LLM["LLMClient (openai_compat / anthropic)"]
    CM -->|"L4: tools/list"| HUB
    CM -->|"L5: prior findings"| PS

    AL --> ORC["Orchestrator (epoch cache, stuck detection)"]
    AL --> CG["CoverageGate (Verification Matrix)"]
    AL --> VE["VerdictEngine (L1/L2/L3)"]
    AL --> PS

    ORC --> HUB["McpClientHub (stdio, lazy-start, timeout, restart <= 2)"]
    ORC --> PS[("ProjectStore SQLite")]
    ORC --> TL["TraceLogger trace.jsonl"]
    LLM --> TL

    HUB -->|stdio JSON-RPC| FS["fs MCP server"]
    HUB -->|stdio JSON-RPC| SL["slither MCP server"]
    HUB -->|stdio JSON-RPC| FD["foundry MCP server + PoC Lint"]

    RG --> TL
```

### 2.2 Thành phần chính

| Thành phần | File | Vai trò |
| --- | --- | --- |
| CLI | [`veriagent/cli/main.py`](veriagent/cli/main.py) | Tự nạp `.env`, parse tham số `audit`, tra đơn giá token, tạo workspace cô lập, chạy phiên, xuất báo cáo. |
| Workspace Manager | [`veriagent/cli/workspace.py`](veriagent/cli/workspace.py) | Copy target sang `.veriagent/workspaces/<audit_id>/workspace/`, tự scaffold `foundry.toml` + `forge-std` offline cho file `.sol` đơn lẻ (ADR D9). |
| ModeController | [`veriagent/cli/mode_controller.py`](veriagent/cli/mode_controller.py) | Điều khiển chế độ `AUTONOMOUS` hoặc REPL (`/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report`). |
| Approval Policies | [`veriagent/cli/policies.py`](veriagent/cli/policies.py) | `AutonomousPolicy` (tự duyệt) và `ReplApprovalPolicy` (hỏi người dùng trước tool có side-effect). |
| AgentLoop | [`veriagent/core/agent_loop.py`](veriagent/core/agent_loop.py) | FSM 5 pha, Plan-Act-Observe-Reflect, kiểm soát ngân sách, chuyển pha, ép PoC khi lặp read-only, gọi `CoverageGate` + `VerdictEngine`. |
| Planner | [`veriagent/core/planner.py`](veriagent/core/planner.py) | Gọi LLM với native tool-calling, validate kế hoạch (`<= 3` bước ở `HYPOTHESIS`/`VERIFY`), xử lý 2 meta-tool, retry khi `tool_calls` rỗng (ép `tool_choice="required"`). |
| ContextManager | [`veriagent/core/context_manager.py`](veriagent/core/context_manager.py) | Lắp prompt L0–L5, sinh L4 tool schema động, giữ `output_data` cho 5 bước gần nhất + findings, nén context theo `DEFAULT_CONTEXT_TOKEN_BUDGET = 36_000`. |
| Orchestrator | [`veriagent/core/orchestrator.py`](veriagent/core/orchestrator.py) | Cổng thực thi duy nhất tới MCP: cache `readOnlyHint` theo `(tool, args_hash, workspace_epoch)`, chỉ tăng epoch khi sửa `.sol` trong `src/`/`test/`, phát hiện lặp (`stuck_threshold=2`), ghi trace. |
| McpClientHub | [`veriagent/core/mcp_hub.py`](veriagent/core/mcp_hub.py) | MCP client hub duy nhất: đọc `mcp_servers.json`, lazy-start, health-check, timeout `_meta.veriagent.timeout_s`, auto-restart tối đa 2 lần, namespace `server.tool`. |
| CoverageGate | [`veriagent/core/coverage_gate.py`](veriagent/core/coverage_gate.py) | Dựng Verification Matrix từ `tools/list`, ép thứ tự `stage`, công nhận `.t.sol` PoC & hoàn tất khi tái hiện `L3`, kiểm tra `RECON` đủ tool. |
| VerdictEngine | [`veriagent/core/verdict_engine.py`](veriagent/core/verdict_engine.py) | Tính `verification_level` và kết luận tất định; dựng `AuditFinding`. |
| LLMClient | [`veriagent/llm/client.py`](veriagent/llm/client.py) | `IReasoning` qua HTTP (`httpx2`): `openai_compat` và `anthropic`, backoff + jitter cho `502`/`503`/`504`/timeout (kết nối mới mỗi retry), parse `Please retry in Xs` cho `429`, hỗ trợ `fallback_models`, tách `429` hết quota. |
| ProjectStore | [`veriagent/memory/project_store.py`](veriagent/memory/project_store.py) | SQLite 7 bảng (`projects`, `files`, `hypotheses`, `findings`, `evidence`, `tool_runs`, `hypothesis_evidence`), hash `sha256` file `.sol`, đánh dấu `STALE`. |
| TraceLogger | [`veriagent/memory/trace_logger.py`](veriagent/memory/trace_logger.py) | Ghi `trace.jsonl` (append-only, thread-safe) và `summarize()` token/cost/latency. |
| ReportGenerator | [`veriagent/report/generator.py`](veriagent/report/generator.py) | Thực thi `IAuditReport`: xuất Markdown + JSON nguyên tử, đối chiếu `Evidence`, nhúng telemetry. |
| Interfaces | [`veriagent/core/interfaces.py`](veriagent/core/interfaces.py) | Các `Protocol` acyclic: `IMcpHub`, `IToolCatalog`, `IPlanning`, `IReasoning`, `IApprovalPolicy`, `IAuditReport`… |

### 2.3 Các tầng prompt (L0–L5)

| Tầng | Nguồn | Nội dung |
| --- | --- | --- |
| L0 | `veriagent/prompts/l0_role_rules.md` | Vai trò, firewall chống prompt-injection, cấm tự gán kết luận. |
| L1 | `veriagent/prompts/l1_methodology.md` | Phương pháp audit 5 pha. |
| L2 | `veriagent/prompts/l2_checklists.md` | Checklist lỗ hổng. |
| L3 | `veriagent/prompts/l3_evidence_triage.md` | Quy tắc bằng chứng & PoC trung thực. |
| L4 | Động từ `tools/list` | Schema tool MCP theo pha + 2 meta-tool `propose_hypotheses`, `request_phase_transition`. |
| L5 | Động từ `ProjectStore` + feedback | `AuditContext`: lịch sử thực thi, giả thuyết đang mở, bằng chứng, findings phiên trước, `execution_feedback`, `user_instruction`. |

---

## 3. Vòng đời Audit & Các pha

### 3.1 Các pha (`AuditPhase`)

```mermaid
stateDiagram-v2
    [*] --> SCOPING
    SCOPING --> RECON: request_phase_transition hoặc auto-advance
    RECON --> HYPOTHESIS: mọi tool phase RECON đã chạy (CoverageGate)
    HYPOTHESIS --> VERIFY: có giả thuyết OPEN/STALE
    HYPOTHESIS --> REPORT: không có giả thuyết
    VERIFY --> REPORT: mọi giả thuyết đã kết luận
    REPORT --> [*]
```

| Pha | Mục tiêu | Điều kiện thoát (do code kiểm soát) |
| --- | --- | --- |
| `SCOPING` | Liệt kê dự án, biên dịch | LLM gọi `request_phase_transition`; **hoặc** đã chạy `>= 1` bước mà LLM vẫn chỉ trả văn bản → tự chuyển sang `RECON`. |
| `RECON` | Quét cấp dự án (AST, call graph, detectors) | `CoverageGate.check_recon_phase_complete()` xác nhận **mọi** tool có `phase ∋ RECON` đã có `ToolRun` `ok`/`not_applicable`. |
| `HYPOTHESIS` | LLM đề xuất giả thuyết qua `propose_hypotheses` | `request_phase_transition` → `VERIFY` (nếu có giả thuyết) hoặc `REPORT`. |
| `VERIFY` | Xác minh từng giả thuyết theo `stage` 1 → 2 → 3 → 4 | Không còn giả thuyết `OPEN`/`IN_PROGRESS`/`STALE`, hoặc đạt `max_hypotheses_verified`. |
| `REPORT` | Promote giả thuyết đã kết luận thành `AuditFinding` | Kết thúc phiên. |

### 3.2 Lọc tool theo pha & capability

- Tool chỉ xuất hiện ở pha có trong `_meta.veriagent.phases` của chính tool đó.
- **Pha `VERIFY` loại bỏ tool `ToolCapability.STATIC`** khỏi danh sách gửi cho LLM (phân tích tĩnh đã chạy ở `RECON`).
- Trong `VERIFY`, nếu **`_verify_non_poc_steps >= 3`** (3 bước liên tiếp không ghi file `.sol` và không chạy tool `DYNAMIC`/`FUZZ` có `read_only_hint=False`):
  1. Chèn nhắc nhở `_verify_poc_nudge` vào tầng L5 (liệt kê tool ghi PoC/chạy test kèm tham số `required`).
  2. Lượt planner kế tiếp chỉ nhận các tool `DYNAMIC`/`FUZZ` có `read_only_hint=False` + meta-tool `request_phase_transition`.
- Tool `ToolCapability.STRUCTURE` (ví dụ `foundry.compile_project`) **không** reset bộ đếm trên.

### 3.3 `workspace_epoch` & cache

- `Orchestrator` cache kết quả tool `readOnlyHint=true` theo khóa `(server.tool, args_hash, workspace_epoch)`.
- `workspace_epoch` **chỉ tăng** khi một tool thực sự ghi/sửa file `.sol` nằm trong `src/` hoặc `test/` (ví dụ `fs.write_poc`). Biên dịch (`compile_project`) không làm tăng epoch.
- Gọi lặp cùng tool + cùng tham số trong cùng epoch: lần thứ 2 gắn cờ `stuck_detected`, lần thứ 3 bị chặn với `STUCK_DUPLICATE_CALL`.

### 3.4 Ngân sách & điều kiện dừng (`BudgetConfig`)

| Trường | Mặc định | Có flag CLI? |
| --- | --- | --- |
| `max_steps` | `80` | ✅ `--max-steps` |
| `max_cost_usd` | `5.0` | ✅ `--max-cost` |
| `max_steps_per_phase` | `SCOPING=10, RECON=15, HYPOTHESIS=15, VERIFY=40, REPORT=5` | ❌ |
| `max_duration_s` | `900` | ❌ |
| `max_tokens` | `200_000` | ❌ |
| `max_plan_retries` | `3` | ❌ |
| `max_poc_repairs` | `3` | ❌ |
| `max_hypotheses_verified` | `20` | ❌ |

| `termination_reason` | Ý nghĩa | `status` |
| --- | --- | --- |
| `Completed all 5 audit phases` | Hoàn tất bình thường | `COMPLETED` |
| `BUDGET_EXCEEDED: max_steps=…` / `max_duration_s` / `max_tokens` / `max_cost_usd` | Hết ngân sách toàn cục | `PARTIAL_STOPPED` |
| `PHASE_BUDGET_EXCEEDED: VERIFY >= N` | Hết bước cho pha `VERIFY` (các pha khác hết bước sẽ tự chuyển pha) | `PARTIAL_STOPPED` |
| `NO_PROGRESS_LIMIT` | 3 lượt liên tiếp không thực thi bước nào, không chuyển pha, không kết luận | `PARTIAL_STOPPED` |
| `REPL session concluded` | Kết thúc phiên REPL bằng `/report`, `/quit`, `/exit` | `COMPLETED` |

Khi dừng sớm, các giả thuyết còn mở được đánh dấu `UNVERIFIED` kèm lý do.

---

## 4. Mức xác minh & Quy tắc kết luận

| Mức | Tên | Bằng chứng |
| --- | --- | --- |
| `L3` | Reproduced | Foundry PoC hoặc fuzz counterexample **đã qua PoC Lint**. |
| `L2` | Traced | `CODE_TRACE` từ public entrypoint + kiểm tra guard/authorization. |
| `L1` | Rule-matched | Cảnh báo tĩnh khớp đúng dòng mã nguồn. |

| Kết luận | Điều kiện (enforce trong `VerdictEngine`) |
| --- | --- |
| `CONFIRMED` | `L3`, **hoặc** `L2` + `L1` từ `>= 2` engine độc lập. |
| `REJECTED` | Đã qua `CoverageGate` **và** có `>= 1` `ToolRun` chứng minh guard/unreachable. |
| `UNVERIFIED` | Mọi trường hợp còn lại (hết ngân sách, lỗi build, thiếu bằng chứng…). |

Trạng thái giả thuyết (`HypothesisStatus`): `OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED` — chuyển trạng thái hợp lệ được kiểm tra bởi `validate_hypothesis_transition`. `severity` được tính tự động từ ma trận `Impact × Likelihood`.

---

## 5. Cài đặt môi trường

### 5.1 Yêu cầu

| Thành phần | Bắt buộc | Ghi chú |
| --- | --- | --- |
| Python `>= 3.11` | ✅ | Đã kiểm thử với Python 3.13. |
| Foundry (`forge`, `cast`, `anvil`) | ✅ cho `foundry` MCP | Cài qua `foundryup`; trên Windows nằm ở `%USERPROFILE%\.foundry\bin`. |
| Slither (`slither-analyzer`) + `solc-select` | ✅ cho `slither.run_detectors` | **Không** nằm trong dependency của `pyproject.toml`; cài riêng. |
| `ripgrep` (`rg`) | Tùy chọn | `fs.search_code` tự fallback sang tìm kiếm Python nếu không có `rg`. |
| API key LLM | ✅ | OpenAI-compatible hoặc Anthropic. |

### 5.2 Cài đặt package

Chạy tại thư mục gốc repository (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Dependency chính (`pyproject.toml`): `mcp`, `pydantic`, `pydantic-settings`, `python-ulid`; nhóm `dev`: `pytest`, `pytest-asyncio`, `ruff`.

### 5.3 Công cụ ngoài

```powershell
# Foundry vào PATH cho phiên hiện tại
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"

# Slither + solc
pip install slither-analyzer solc-select
solc-select install 0.8.20
solc-select use 0.8.20

# Kiểm tra
forge --version
slither --version
solc --version
```

---

## 6. Cấu hình LLM & biến môi trường

### 6.1 Biến môi trường được đọc trong code

| Biến | Đọc ở | Mặc định | Ý nghĩa |
| --- | --- | --- | --- |
| `VERIAGENT_PROVIDER` | `cli/main.py` | `openai_compat` | `openai_compat` hoặc `anthropic`. |
| `VERIAGENT_MODEL` | `cli/main.py` | `gpt-4o` | Model ID (cần hỗ trợ native tool-calling). |
| `VERIAGENT_API_KEY` | `cli/main.py` | — | API key; fallback sang `OPENAI_API_KEY`. |
| `OPENAI_API_KEY` | `cli/main.py` | — | Fallback khi không đặt `VERIAGENT_API_KEY`. |
| `VERIAGENT_BASE_URL` | `cli/main.py` | `https://api.openai.com/v1` hoặc `https://api.anthropic.com/v1` | Base URL tùy chỉnh (Gemini OpenAI-compatible, OpenRouter…). |
| `VERIAGENT_MAX_RETRIES` | `cli/main.py` | `3` | Số lần retry tối đa cho lỗi tạm thời (`502`/`503`/`504`/timeout/`429` rate-limit). |
| `VERIAGENT_FALLBACK_MODELS` | `cli/main.py` | `""` | Danh sách model dự phòng (phân tách bằng dấu `,`) tự chuyển khi model chính gặp `502`/`503`/`504` hết lượt retry. |
| `VERIAGENT_INPUT_COST_PER_1M_USD` | `cli/main.py` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M input tokens. |
| `VERIAGENT_OUTPUT_COST_PER_1M_USD` | `cli/main.py` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M output tokens. |
| `VERIAGENT_FORGE_STD_PATH` | `cli/workspace.py` | Tự tìm local hoặc tạo bản offline tối giản | Đường dẫn thư mục `forge-std` để copy offline khi auto-scaffold. |
| `VERIAGENT_WORKSPACE_ROOT` | `mcp_servers/common.py` | do `McpClientHub` tự đặt | Fallback roots cho MCP server khi client không hỗ trợ `roots/list`. |
| `VERIAGENT_ARTIFACTS_DIR` | `mcp_servers/common.py` | `.veriagent/artifacts` | Nơi MCP server lưu output lớn (`veriagent://runs/<id>/<name>`), tương đối với workspace root. |
| `FOUNDRY_FFI` | `mcp_servers.json`, `foundry_server.py` | `false` | Luôn bị ép `false` khi chạy `forge`. |

> [!NOTE]
> `veriagent/cli/main.py` **tự động nạp file `.env`** (`override=False`) khi khởi chạy. Các biến đã đặt sẵn trên shell PowerShell (`$env:...`) vẫn được ưu tiên cao hơn `.env`.

### 6.2 Ví dụ `.env`

```dotenv
# OpenAI
VERIAGENT_PROVIDER=openai_compat
VERIAGENT_MODEL=gpt-4o
VERIAGENT_API_KEY=sk-...
VERIAGENT_BASE_URL=

# Hoặc gateway/proxy với fallback model chống 502
# VERIAGENT_PROVIDER=openai_compat
# VERIAGENT_BASE_URL=https://api.modelapi.vn/v1
# VERIAGENT_API_KEY=...
# VERIAGENT_MODEL=gpt-6.2-astra
# VERIAGENT_MAX_RETRIES=1
# VERIAGENT_FALLBACK_MODELS=gpt-5.6-terra,gpt-6.1-terra,gpt-5.6-luna

# Hoặc Gemini qua cổng OpenAI-compatible
# VERIAGENT_PROVIDER=openai_compat
# VERIAGENT_MODEL=gemini-2.5-flash
# VERIAGENT_API_KEY=AIza...
# VERIAGENT_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
```

### 6.3 Hành vi của `LLMClient`

- Mặc định `LlmConfig`: `temperature=0.0`, `max_tokens=4096`, `timeout_s=60`, `max_retries=3`, `base_backoff_s=1.0`, `max_backoff_s=8.0`, `jitter_ratio=0.2` (chờ `1s, 2s, 4s` + jitter nhẹ).
- Retry HTTP `500`/`502`/`503`/`504`, lỗi mạng (`TransportError`), timeout (`TimeoutException`), mở kết nối mới kèm `connection: close` ở mỗi lần retry và rút gọn trang HTML Cloudflare 502 trong log.
- Với HTTP `429`: tự parse `Please retry in Xs` / `"retryDelay"` / `retry-after` cho rate-limit tạm thời; **dừng ngay không retry** nếu là lỗi hết quota/billing (`insufficient_quota`, `billing_hard_limit`…) hoặc lỗi `400`/`401`/`403`/`404`.
- Nếu cấu hình `VERIAGENT_FALLBACK_MODELS`, tự chuyển sang model dự phòng khi model chính hết retry do lỗi tạm thời (không chuyển với lỗi `400`/`401`/`403`/`404`).
- Tên tool `server.tool` được mã hóa thành `server__tool` khi gửi cho provider và giải mã lại khi nhận.
- Phát hiện context overflow (`400`/`413`) để `Planner` retry với context rút gọn.

---

## 7. Sử dụng CLI

CLI được gọi qua module Python (chưa đăng ký console script):

```powershell
.\.venv\Scripts\python.exe -m veriagent.cli.main audit <target> [options]
```

### 7.1 Tham số `audit`

| Tham số | Mặc định | Mô tả |
| --- | --- | --- |
| `target` | — | Đường dẫn file `.sol` đơn lẻ hoặc thư mục dự án. CLI luôn copy sang `.veriagent/workspaces/<audit_id>/workspace/` và tự scaffold Foundry nếu cần (không sửa mã nguồn gốc). |
| `--mode` | `autonomous` | `autonomous` hoặc `repl`. |
| `--scope` | `[]` | Danh sách file/contract ưu tiên. |
| `--objective` | `Comprehensive smart contract security audit` | Mục tiêu audit đưa vào prompt. |
| `--max-steps` | `80` | `BudgetConfig.max_steps`. |
| `--max-cost` | `5.0` | `BudgetConfig.max_cost_usd`. |
| `--model` | `$VERIAGENT_MODEL` hoặc `gpt-4o` | Model ID. |
| `--provider` | `$VERIAGENT_PROVIDER` hoặc `openai_compat` | `openai_compat` / `anthropic`. |
| `--input-cost-per-1m` | Bảng giá hoặc `$VERIAGENT_INPUT_COST_PER_1M_USD` | Ghi đè đơn giá USD / 1M input tokens. |
| `--output-cost-per-1m` | Bảng giá hoặc `$VERIAGENT_OUTPUT_COST_PER_1M_USD` | Ghi đè đơn giá USD / 1M output tokens. |
| `--mcp-config` | `mcp_servers.json` | File registry MCP server. |
| `--db` | `memory/project_store.sqlite` | Đường dẫn SQLite `ProjectStore`. |
| `--report-dir` | `.veriagent/workspaces/<audit_id>/reports` | Thư mục xuất báo cáo. |
| `--report-formats` | `markdown json` | Một hoặc nhiều giá trị: `markdown`, `md`, `json`. |

### 7.2 Chế độ REPL (`--mode repl`)

Chế độ REPL cho phép kiểm toán viên điều khiển từng bước, tự động phê duyệt tool read-only (`readOnlyHint=true`), và hỏi xác nhận `[REPL Gate] ... [y/n]:` trước mọi tool có side-effect (`foundry.compile_project`, `fs.write_poc`, `foundry.run_test`). Nếu chọn `n` hoặc `n: <lý do>`, lệnh bị chặn (`DENIED`) và lý do được đưa vào `execution_feedback` để agent re-plan ở lượt sau.

| Lệnh | Mô tả |
| --- | --- |
| `/status` | Đồng bộ hash `.sol`, hiển thị pha hiện tại, số bước, `workspace_epoch`, tokens, chi phí, số giả thuyết `stale`, và trạng thái `CoverageGate`. |
| `/scope [file...]` | Xem hoặc đặt scope ưu tiên rồi chạy một lượt lập kế hoạch ở pha hiện tại. |
| `/hypo` hoặc `/hypo list` | Liệt kê giả thuyết đã lưu trong `project_store.sqlite` (kèm trạng thái `OPEN`, `IN_PROGRESS`, `CONFIRMED`, `STALE`...). |
| `/hypo add <VULN_TYPE> <file> [function] -- <trigger>` | Thêm giả thuyết thủ công (hệ thống tự sinh mã `HYP-...`). |
| `/verify <hypothesis_id>` | Chuyển sang `VERIFY` và chạy một lượt xác minh cho giả thuyết. |
| `/run <server.tool> <json_args>` | Gọi trực tiếp một MCP tool qua `Orchestrator` (ghi `ToolRun`, `Evidence` và `trace.jsonl`). |
| `<chỉ dẫn tự do>` | Nhập câu lệnh tự nhiên không có `/` để hướng dẫn LLM chạy 1 lượt (ví dụ chuyển pha `SCOPING → RECON → HYPOTHESIS` để tự đề xuất giả thuyết). |
| `/report` | Kết thúc phiên và xuất báo cáo Markdown + JSON. |
| `/quit`, `/exit` | Thoát phiên REPL. |

`VULN_TYPE` thuộc enum `VulnerabilityType`: `REENTRANCY`, `ACCESS_CONTROL`, `ARITHMETIC`, `UNCHECKED_LOW_LEVEL_CALL`, `ORACLE_MANIPULATION`, `FLASH_LOAN`, `DENIAL_OF_SERVICE`, `FRONT_RUNNING`, `BAD_RANDOMNESS`, `TIME_MANIPULATION`, `SHORT_ADDRESS`, `SIGNATURE_REPLAY`, `PROXY_STORAGE_COLLISION`, `PRECISION_LOSS`, `LOGIC_ERROR`.

#### Ví dụ chạy REPL trên hợp đồng SmartBugs (`samples\smartbugs\simple_dao.sol`)

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"
solc-select install 0.4.26
solc-select use 0.4.26

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode repl `
  --mcp-config .veriagent\mcp_servers.smoke.json `
  --db .veriagent\smartbugs_store.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-dir .veriagent\smartbugs_reports `
  --report-formats markdown json
```

Phiên tương tác mẫu trong dấu nhắc `veriagent[SCOPING]>`:

```text
veriagent[SCOPING]> /scope src/simple_dao.sol
veriagent[SCOPING]> /hypo add REENTRANCY src/simple_dao.sol withdraw -- External call.value before credit[msg.sender] -= amount
veriagent[SCOPING]> /hypo list
veriagent[SCOPING]> /verify <HYP-...>
# Khi hiện [REPL Gate] cho fs.write_poc / foundry.run_test -> gõ y rồi Enter (hoặc n: <lý do> để thử DENIED re-plan)
veriagent[VERIFY]> /status
veriagent[VERIFY]> /report
```

*(Hoặc để VeriAgent tự suy luận giả thuyết mà không cần `/hypo add`: gõ lần lượt `Finish scoping and transition to RECON` → `Run all reconnaissance and static analysis tools on src/simple_dao.sol` → `Analyze src/simple_dao.sol and propose concrete vulnerability hypotheses using propose_hypotheses` → `/hypo list` → `/verify <HYP-...>`.)*

Chạy bộ test REPL tự động offline (kiểm chứng bộ nhớ liên phiên SQLite, phát hiện `STALE`, đủ lệnh REPL và `DENIED` re-plan):

```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_repl_e2e.py tests/cli/test_mode_controller_repl.py -v
```

---

## 8. Chạy Smoke Test End-to-End

Hướng dẫn đầy đủ: [`docs/howtorun.md`](docs/howtorun.md). Tóm tắt:

### 8.1 Cấu hình MCP chỉ bật server đã cài đặt

`mcp_servers.json` gốc đang bật `w3goaudit`, `ocr`, `onchain` nhưng các module này **chưa tồn tại**, nên cần file cấu hình riêng:

```powershell
New-Item -ItemType Directory -Force -Path .veriagent | Out-Null
@'
{
  "mcpServers": {
    "fs":      { "transport": "stdio", "command": "python", "args": ["-m", "veriagent.mcp_servers.fs_server"], "env": {}, "enabled": true },
    "slither": { "transport": "stdio", "command": "python", "args": ["-m", "veriagent.mcp_servers.slither_server"], "env": {}, "enabled": true },
    "foundry": { "transport": "stdio", "command": "python", "args": ["-m", "veriagent.mcp_servers.foundry_server"], "env": { "FOUNDRY_FFI": "false" }, "enabled": true }
  }
}
'@ | Set-Content -Encoding UTF8 .veriagent\mcp_servers.smoke.json
```

### 8.2 Chạy audit trực tiếp trên file `.sol` đơn lẻ hoặc dự án Foundry

CLI tự nạp `.env`, tự copy target sang `.veriagent/workspaces/<audit_id>/workspace/`, và tự tạo `foundry.toml` + `forge-std` offline nếu là file `.sol` đơn lẻ:

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode autonomous `
  --mcp-config .veriagent\mcp_servers.smoke.json `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-formats markdown json
```

Kỳ vọng: phát hiện `REENTRANCY`, viết PoC vượt PoC Lint, chạy `forge test` pass và chốt **`CONFIRMED` (`L3`, `CRITICAL`)**.

---

## 9. Đọc kết quả đầu ra

### 9.1 Output của CLI

CLI in ra JSON của `AuditSessionOutput` kèm khóa `reports`:

```json
{
  "audit_id": "AUD-01...",
  "status": "COMPLETED | PARTIAL_STOPPED | FAILED",
  "termination_reason": "...",
  "findings": [ ... ],
  "evidence_records": [ ... ],
  "execution_summary": {
    "executed_steps": 0,
    "phase_steps": { "SCOPING": 0 },
    "workspace_epoch": 0,
    "total_tokens": 0,
    "total_cost_usd": 0.0,
    "verified_count": 0,
    "unverified_hypotheses": []
  },
  "reports": { "markdown": "...", "json": "..." }
}
```

### 9.2 Vị trí các artefact

| Artefact | Vị trí |
| --- | --- |
| Báo cáo Markdown | `<report-dir>/<audit_id>_report.md` |
| Báo cáo JSON | `<report-dir>/<audit_id>_report.json` |
| Trace LLM/MCP | `.veriagent/workspaces/<audit_id>/trace.jsonl` |
| Bản sao workspace cô lập | `.veriagent/workspaces/<audit_id>/workspace/` |
| SQLite state | Giá trị `--db` (mặc định `memory/project_store.sqlite`) |
| PoC do agent sinh | `.veriagent/workspaces/<audit_id>/workspace/test/veriagent_poc/PoC_<hypothesis_id>.t.sol` |
| Output lớn của MCP (trace `forge`, JSON Slither) | `.veriagent/workspaces/<audit_id>/workspace/.veriagent/artifacts/runs/<run_id>/...`, truy cập qua URI `veriagent://runs/<run_id>/<name>` |

### 9.3 Nội dung báo cáo

- Tóm tắt theo `Verification Level` (`L3`/`L2`/`L1`) và `Severity`.
- Từng finding: `hypothesis_id`, loại lỗ hổng + SWC/OWASP/DASP, `Impact × Likelihood`, vị trí, mô tả, khuyến nghị, giới hạn.
- Bảng **Evidence Cross-Check**: `evidence_id`, loại, tool nguồn, `run_id`, `resource_uri`, `sha256`; evidence thiếu được đánh dấu `MISSING`.
- **Telemetry & Cost** từ `trace.jsonl`: số LLM/MCP call, cached call, tokens, chi phí, latency.

### 9.4 Đọc nhanh `trace.jsonl`

```powershell
$trace = Get-ChildItem .veriagent\workspaces\*\trace.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content $trace | ConvertFrom-Json | Select-Object event_type, phase, model, full_tool_name, status, error_code, input_tokens, output_tokens, latency_ms, duration_ms | Format-Table
```

---

## 10. Danh mục MCP server & tool

Metadata dưới đây được khai báo trong từng server qua `veriagent_meta(...)` và được `McpClientHub` đọc động.

### `fs` — [`veriagent/mcp_servers/fs_server.py`](veriagent/mcp_servers/fs_server.py)

| Tool | Phases | Capability | Stage | readOnly |
| --- | --- | --- | --- | --- |
| `fs.list_project` | SCOPING, RECON | structure | 1 | ✅ |
| `fs.read_file` | SCOPING, RECON, HYPOTHESIS, VERIFY | structure | 1 | ✅ |
| `fs.search_code` | RECON, HYPOTHESIS, VERIFY | structure | 1 | ✅ |
| `fs.find_symbol` | RECON, HYPOTHESIS, VERIFY | structure | 1 | ✅ |
| `fs.write_poc` | VERIFY | dynamic | 3 | ❌ |

### `slither` — [`veriagent/mcp_servers/slither_server.py`](veriagent/mcp_servers/slither_server.py)

| Tool | Phases | Capability | Stage | readOnly |
| --- | --- | --- | --- | --- |
| `slither.get_ast` | RECON, VERIFY | structure | 1 | ✅ |
| `slither.get_inheritance_graph` | RECON, VERIFY | structure | 1 | ✅ |
| `slither.get_call_graph` | RECON, VERIFY | structure | 1 | ✅ |
| `slither.run_detectors` | RECON | static | 2 | ✅ |
| `slither.query_findings` | VERIFY | static | 2 | ✅ (bị lọc khỏi danh sách gửi LLM ở `VERIFY`) |

### `foundry` — [`veriagent/mcp_servers/foundry_server.py`](veriagent/mcp_servers/foundry_server.py)

| Tool | Phases | Capability | Stage | readOnly |
| --- | --- | --- | --- | --- |
| `foundry.compile_project` | SCOPING, VERIFY | structure | 1 | ❌ |
| `foundry.get_storage_layout` | HYPOTHESIS, VERIFY | structure | 1 | ✅ |
| `foundry.run_test` | VERIFY | dynamic | 3 | ❌ |
| `foundry.run_fuzz_invariant` | VERIFY | fuzz | 3 | ❌ |

`foundry.run_test` chạy PoC Lint ([`poc_lint.py`](veriagent/mcp_servers/poc_lint.py)) trước, rồi `forge test --match-path <file> -vvvv --json` với `FOUNDRY_FFI=false`, `FOUNDRY_FS_PERMISSIONS=[]`. Lỗi lint/biên dịch được trả về dạng business error có thể sửa (`recoverable=true`).

### Bảo vệ sandbox (chung)

[`veriagent/mcp_servers/common.py`](veriagent/mcp_servers/common.py) cung cấp `resolve_within_roots` (chặn path traversal ra ngoài MCP roots → `SANDBOX_VIOLATION`), `run_subprocess_isolated` (kill toàn bộ process tree khi timeout), và `ArtifactStore` (lưu output lớn kèm `sha256`).

---

## 11. Cấu trúc thư mục

```text
.
├── AGENTS.md                    # Quy tắc kiến trúc & lệnh kiểm tra cho contributor/agent
├── mcp_servers.json             # Registry MCP server (stdio)
├── pyproject.toml               # Metadata package, dependency, cấu hình pytest/ruff
├── topic.md                     # Yêu cầu đề tài
├── docs/
│   ├── ADR-v2-accepted.md       # Quyết định kiến trúc D1–D14 (nguồn chân lý)
│   ├── plan.md                  # Kế hoạch triển khai theo giai đoạn
│   └── howtorun.md              # Hướng dẫn smoke test end-to-end
├── diagram/                     # Sơ đồ draw.io (agent_core.xml, system_component.xml)
├── Report/                      # Báo cáo luận văn (LaTeX)
├── samples/smartbugs/simple_dao.sol
├── veriagent/
│   ├── cli/                     # main.py, workspace.py, mode_controller.py, policies.py
│   ├── core/                    # agent_loop, planner, context_manager, orchestrator,
│   │                            # mcp_hub, coverage_gate, verdict_engine, interfaces
│   ├── llm/                     # client.py (LLMClient, LlmConfig, LlmProviderFormat)
│   ├── mcp_servers/             # common.py, fs_server.py, slither_server.py,
│   │                            # foundry_server.py, poc_lint.py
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

Thư mục sinh ra khi chạy (đã có trong `.gitignore`): `.veriagent/` (workspaces, artifacts, cấu hình smoke), `memory/` (SQLite mặc định), `.venv/`.

---

## 12. Phát triển & Mở rộng

### 12.1 Kiểm thử & lint

```powershell
# Toàn bộ test suite
.\.venv\Scripts\python.exe -m pytest -v

# Theo nhóm
.\.venv\Scripts\python.exe -m pytest tests/schemas tests/core/test_interfaces.py
.\.venv\Scripts\python.exe -m pytest tests/llm tests/core tests/cli tests/integration/test_agent_loop_e2e.py -v
.\.venv\Scripts\python.exe -m pytest tests/core/test_mcp_hub.py tests/mcp_servers
.\.venv\Scripts\python.exe -m pytest tests/memory -v
.\.venv\Scripts\python.exe -m pytest tests/report tests/eval -v
.\.venv\Scripts\python.exe -m pytest tests/integration/test_walking_skeleton.py -v

# Lint & format
.\.venv\Scripts\ruff.exe check veriagent tests
.\.venv\Scripts\ruff.exe format --check veriagent tests
```

> [!NOTE]
> `tests/integration/test_walking_skeleton.py` khởi động MCP server thật qua `stdio` và cần `slither`/`forge` trong `PATH` cho một số bước. Ruff dùng `line-length = 100`.

### 12.2 Thêm MCP server / tool mới

Theo ADR D2/D14, **không cần sửa bất kỳ file nào trong `veriagent/core/`**:

1. Tạo server bằng Python MCP SDK (tham khảo `fs_server.py`) và khai báo metadata:

   ```python
   from mcp import types
   from mcp.server.mcpserver import MCPServer
   from veriagent.mcp_servers.common import veriagent_meta

   server = MCPServer(name="mytool", version="0.1.0", log_level="WARNING")

   @server.tool(
       name="scan",
       description="Mô tả ngắn gọn tool.",
       annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False),
       meta=veriagent_meta(phases=["RECON", "VERIFY"], capability="static", stage=2, timeout_s=120.0),
   )
   async def scan(target_path: str) -> types.CallToolResult:
       ...

   if __name__ == "__main__":
       server.run(transport="stdio")
   ```

2. Server phải tự kiểm tra path bằng `resolve_within_roots(...)`, trả `{"status": "not_applicable", "reason": ...}` khi không áp dụng được, và dùng `is_error=True` cho business error.
3. Đăng ký trong `mcp_servers.json`:

   ```json
   "mytool": {
     "transport": "stdio",
     "command": "python",
     "args": ["-m", "veriagent.mcp_servers.mytool_server"],
     "env": {},
     "enabled": true
   }
   ```

4. Viết test qua `McpClientHub` (xem `tests/mcp_servers/test_fs_server.py`), sau đó chạy lại `pytest` + `ruff`, đảm bảo `test_core_has_no_hardcoded_tool_names_or_subprocess` vẫn pass.

`capability` hợp lệ: `structure`, `static`, `dynamic`, `fuzz`, `onchain`. `stage` trong khoảng `1`–`4`. Mọi tool thiếu `_meta.veriagent` sẽ bị `McpClientHub` từ chối.

---

## 13. Evaluation Harness

Gói [`veriagent/eval/`](veriagent/eval/) phục vụ thực nghiệm (ADR D8):

| Module | Nội dung |
| --- | --- |
| `datasets/` | `BenchmarkCase`, `GroundTruthBug`, loader `load_smartbugs_curated`, `load_damn_vulnerable_defi`, `load_public_audit_manifest`, `normalize_category`. |
| `matcher.py` | `match_findings`: ghép 1-1 tham lam theo ưu tiên `function` > `line_range` (± `line_tolerance`) > `file_contract`. |
| `baselines/chat_only.py` | `ChatOnlyBaseline`: gọi LLM với `tools=[]`. |
| `baselines/manual_tools.py` | `ManualToolsBaseline`: chạy động các tool `static`/`fuzz` read-only từ `IMcpHub.list_tools()`. |
| `metrics.py` | `compute_run_metrics`, `aggregate_runs` (bắt buộc `N >= 3`, `mean ± std`), `AblationConfig(disable_coverage_gate, disable_poc_verification)`, `format_comparison_markdown`. |

> [!NOTE]
> Hiện chưa có CLI/script chạy benchmark end-to-end; các module được dùng dưới dạng thư viện Python và đã có unit test trong `tests/eval/`.

---

## 14. Trạng thái hiện tại & Giới hạn đã biết

| Hạng mục | Trạng thái |
| --- | --- |
| `fs`, `slither`, `foundry` MCP server | ✅ Đã triển khai & có test. |
| Cô lập workspace `.veriagent/workspaces/<audit_id>/workspace/` + auto-scaffold `.sol` (ADR D9) | ✅ Đã triển khai & có test (`veriagent/cli/workspace.py`). |
| Tự nạp `.env`, bảng đơn giá token & `VERIAGENT_FALLBACK_MODELS` | ✅ Đã triển khai & có test (`veriagent/cli/main.py`, `veriagent/llm/client.py`). |
| `w3goaudit`, `ocr`, `onchain` | ⚠️ Có trong `mcp_servers.json` (đang `enabled: true`) nhưng **chưa có module**; dùng cấu hình smoke ở mục 8.1. |
| `echidna` plugin (`plugins/template_mcp_server/`) | ⚠️ Khai báo `enabled: false`; thư mục `plugins/` chưa được tạo. |
| Console script `veriagent` | ⚠️ Chưa đăng ký; dùng `python -m veriagent.cli.main`. |
| Lớp `app/` (UI/API) | ⏳ Dự kiến trong tương lai. |

---

## 15. Xử lý sự cố

| Triệu chứng | Nguyên nhân / Cách xử lý |
| --- | --- |
| `ModuleNotFoundError: veriagent.mcp_servers.w3goaudit_server` | Đang dùng `mcp_servers.json` gốc. Truyền `--mcp-config .veriagent\mcp_servers.smoke.json`. |
| HTTP `401` / thiếu API key | Chưa nạp `.env` vào phiên PowerShell, hoặc đặt sai tên biến (CLI chỉ đọc `VERIAGENT_API_KEY` và `OPENAI_API_KEY`). |
| HTTP `429` liên tục | `LLMClient` tự chờ theo `Please retry in Xs`; nếu vẫn hết `max_retries=3`, dùng model/gói có quota cao hơn. |
| `FORGE_UNAVAILABLE` | `forge` không có trong `PATH`: `$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"`. |
| Slither `InvalidCompilation` | Phiên bản `solc` không khớp pragma: `solc-select use <version>`. |
| `POC_LINT_FAILED` | PoC dùng cheatcode bị cấm hoặc thiếu assert trên state hợp đồng mục tiêu — xem `violations` trong output. |
| `NO_PROGRESS_LIMIT` | LLM nhiều lượt không gọi tool hợp lệ. Kiểm tra `trace.jsonl`; thử model có tool-calling tốt hơn. |
| `PHASE_BUDGET_EXCEEDED: VERIFY >= 40` / finding `UNVERIFIED` | Tăng `--max-steps`; xem `trace.jsonl` để biết bước nào trả `COMPILER_ERROR`/`POC_LINT_FAILED`. |
| `STUCK_DUPLICATE_CALL` | Gọi cùng tool + cùng tham số `>= 3` lần trong cùng `workspace_epoch`; agent sẽ được nhắc chuyển hành động. |

---

## 16. Tài liệu liên quan

- [`docs/ADR-v2-accepted.md`](docs/ADR-v2-accepted.md) — Kiến trúc đã chấp thuận (ưu tiên cao nhất khi có mâu thuẫn).
- [`AGENTS.md`](AGENTS.md) — Quy tắc bắt buộc khi đóng góp code.
- [`docs/plan.md`](docs/plan.md) — Kế hoạch & checklist từng giai đoạn.
- [`docs/howtorun.md`](docs/howtorun.md) — Smoke test chi tiết.
- [`topic.md`](topic.md) — Yêu cầu đề tài.
- `Report/Contents/Chapter3/`, `diagram/` — Thiết kế trong báo cáo (nếu mâu thuẫn, theo ADR).
