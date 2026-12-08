# Hướng dẫn chạy End-to-End thực tế (Autonomous & REPL)

Tài liệu này hướng dẫn từng bước chạy phiên kiểm toán **End-to-End thực tế** trên Windows PowerShell: kết nối **LLM thật** (`temperature=0.0`, native tool-calling, có hỗ trợ fallback model) qua `stdio` JSON-RPC tới **4 MCP server đã triển khai sẵn** (`fs`, `slither`, `w3goaudit`, `foundry`) trong [`mcp_servers.json`](../mcp_servers.json), để trinh sát, đối chiếu tĩnh đa động cơ, viết Foundry PoC vượt **PoC Lint**, chạy `forge test` xác minh mức **`L3` (`CONFIRMED`)**, và xuất báo cáo Markdown + JSON kèm telemetry từ `trace.jsonl`.

> Tài liệu tổng quan kiến trúc: [`README.md`](../README.md) · Hợp đồng kiến trúc: [`docs/ADR-v2-accepted.md`](ADR-v2-accepted.md)

---

## 1. Điều kiện tiên quyết & Kiểm tra công cụ nhị phân

Mở **PowerShell** tại thư mục gốc dự án:

```powershell
# 1. Đưa Foundry (forge, cast, anvil) và Go bin (w3goaudit) vào PATH của phiên hiện tại
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"

# 2. Cài/chọn phiên bản solc phù hợp cho Slither
#    - Dùng 0.4.26 cho mẫu SmartBugs legacy (samples/smartbugs/simple_dao.sol)
#    - Dùng 0.8.20 cho hợp đồng Solidity 0.8.x (tests/fixtures/vulnerable_vault.sol)
solc-select install 0.4.26
solc-select install 0.8.20
solc-select use 0.4.26

# 3. Xác nhận các công cụ thực thi
.\.venv\Scripts\python.exe --version
forge --version
slither --version
solc --version
w3goaudit version
```

Nếu chưa cài package Python hoặc binary ngoài:

```powershell
# Cài editable package & công cụ dev vào .venv
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Cài Slither + solc-select
pip install slither-analyzer solc-select

# Cài W3GoAudit (cần Go >= 1.22; binary nằm ở %USERPROFILE%\go\bin\w3goaudit.exe)
go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest
```

> **Lưu ý:** `w3goaudit_server.py` tự dò binary theo thứ tự `W3GOAUDIT_BIN` → `PATH` → `GOBIN` → `GOPATH/bin` → `~/go/bin`, nên vẫn chạy được ngay cả khi bạn quên thêm `%USERPROFILE%\go\bin` vào `PATH`.

---

## 2. Cấu hình LLM (Primary + Fallback) trong `.env`

`veriagent/cli/main.py` **tự động nạp file `.env`** bằng `python-dotenv` (`override=False`, các biến đã đặt sẵn trên shell PowerShell sẽ ghi đè `.env`). Sao chép mẫu từ [`.env.example`](../.env.example):

```powershell
Copy-Item .env.example .env
```

Các biến môi trường LLM được hỗ trợ trong mã nguồn:

| Biến môi trường | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `VERIAGENT_PROVIDER` | `openai_compat` | Định dạng API: `openai_compat` hoặc `anthropic`. |
| `VERIAGENT_MODEL` | `gpt-4o` | Model ID chính (phải hỗ trợ native tool-calling). |
| `VERIAGENT_API_KEY` | — | API key (fallback sang `OPENAI_API_KEY`). |
| `VERIAGENT_BASE_URL` | OpenAI / Anthropic mặc định | Base URL tùy chỉnh (Gemini OpenAI-compatible, OpenRouter, gateway nội bộ…). |
| `VERIAGENT_LLM_TIMEOUT_S` | `90.0` | Timeout HTTP (giây) cho mỗi lượt gọi LLM (có thể ghi đè bằng `--llm-timeout-s`). |
| `VERIAGENT_MAX_RETRIES` | `3` | Số lần retry tối đa cho lỗi tạm thời (`5xx`, timeout, `429` rate-limit). |
| `VERIAGENT_FALLBACK_MODELS` | `""` | Danh sách model dự phòng phân tách bằng dấu `,`, tự động chuyển khi model chính hết retry hoặc bị content/safety filter. |
| `VERIAGENT_INPUT_COST_PER_1M_USD` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M input tokens. |
| `VERIAGENT_OUTPUT_COST_PER_1M_USD` | Tra bảng `MODEL_PRICING_PER_1M_USD` | Ghi đè đơn giá USD / 1M output tokens. |

### Ví dụ cấu hình `.env`

- **Phương án A — Gateway / Proxy có Fallback Model (giống `.env.example`):**
  ```dotenv
  VERIAGENT_PROVIDER=openai_compat
  VERIAGENT_BASE_URL=https://api.modelapi.vn/v1
  VERIAGENT_API_KEY=sk-xxxxxxxxxxxxxxxx
  VERIAGENT_MODEL=gpt-6.2-astra
  VERIAGENT_MAX_RETRIES=1
  VERIAGENT_FALLBACK_MODELS=gpt-5.6-terra,gpt-6.1-terra,gpt-5.6-luna,gpt-6-astra
  ```

- **Phương án B — OpenAI gốc:**
  ```dotenv
  VERIAGENT_PROVIDER=openai_compat
  VERIAGENT_MODEL=gpt-4o
  VERIAGENT_API_KEY=sk-proj-xxxxxxxxxxxxxxxx
  VERIAGENT_BASE_URL=
  ```

- **Phương án C — Anthropic Claude:**
  ```dotenv
  VERIAGENT_PROVIDER=anthropic
  VERIAGENT_MODEL=claude-3-7-sonnet-latest
  VERIAGENT_API_KEY=sk-ant-xxxxxxxxxxxxxxxx
  VERIAGENT_BASE_URL=
  ```

---

## 3. Cấu hình MCP Registry (`mcp_servers.json`)

[`mcp_servers.json`](../mcp_servers.json) ở thư mục gốc **đã sẵn sàng chạy trực tiếp** (không cần tạo file `mcp_servers.smoke.json` riêng):
- **Đang bật (`"enabled": true`):** `fs`, `slither`, `w3goaudit`, `foundry` (mỗi server đều khai báo `"phases"` để `McpClientHub` áp dụng phase-aware lazy-start — ví dụ `slither` và `w3goaudit` chưa khởi động ở pha `SCOPING`).
- **Đang tắt (`"enabled": false`):** `ocr`, `onchain`, `echidna` (các module/plugin mở rộng dự kiến).
- `McpClientHub` tự ánh xạ `"command": "python"` sang đúng interpreter đang chạy (`.\.venv\Scripts\python.exe`).

---

## 4. Chạy End-to-End ở chế độ Autonomous (`--mode autonomous`)

### 4.1 Chạy trực tiếp trên tệp `.sol` đơn lẻ (`samples\smartbugs\simple_dao.sol`)

CLI luôn sao chép mục tiêu vào workspace cô lập `.veriagent/workspaces/<audit_id>/workspace/` (không bao giờ sửa tệp gốc), tự động tạo `foundry.toml` (`auto_detect_solc = true`, `ffi = false`, `fs_permissions = []`) + `forge-std` offline, và tái sử dụng build cache tại `.veriagent/build_cache/` giữa các phiên:

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"
solc-select use 0.4.26

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode autonomous `
  --db .veriagent\simple_dao.sqlite `
  --max-steps 45 `
  --max-recon-steps 6 `
  --max-tokens 300000 `
  --max-duration-s 600 `
  --max-cost 1.0 `
  --report-formats markdown json
```

Luồng thực thi thực tế qua 5 pha:
1. **`SCOPING` (Deterministic Bootstrap — 0 LLM calls):** tự động chạy `fs.list_project` → `fs.read_file` → `foundry.compile_project` (tận dụng `.veriagent/build_cache/` nếu đã build trước đó), rồi tự chuyển sang `RECON`. *(Có thể tắt bằng `--no-bootstrap-scoping`.)*
2. **`RECON`:** chạy các công cụ trinh sát & phân tích tĩnh cấp dự án (`slither.get_ast`, `slither.get_inheritance_graph`, `slither.get_call_graph`, `slither.run_detectors`, `w3goaudit.get_auth_and_workflows`, `w3goaudit.run_scan`). Nếu chạm `--max-recon-steps`, code tự chạy nốt các static tool còn thiếu trước khi chuyển pha.
3. **`HYPOTHESIS`:** LLM gọi `propose_hypotheses` đề xuất các giả thuyết lỗ hổng kèm `target_location` và `trigger_condition`, sau đó hệ thống tự chuyển sang `VERIFY`.
4. **`VERIFY`:**
   - Tự động đối chiếu tĩnh đa động cơ (`slither.query_findings` & `w3goaudit.query_findings`) với `0` lượt LLM bằng `cached_resource_uri` từ `RECON` để gắn `STATIC_ALERT` vào `hypothesis_id`.
   - Kiểm tra cấu trúc/phân quyền (`w3goaudit.get_auth_and_workflows` tạo `CODE_TRACE`), chạy PoC nguyên tử (`foundry.run_test` với `test_contract_code` + `hypothesis_id`, hoặc `fs.write_poc` → `foundry.run_test`).
   - `poc_lint.py` kiểm tra trung thực trước khi chạy `forge test -vvvv --json`.
   - `VerdictEngine` chốt `CONFIRMED` (`L3` nếu PoC tái hiện thành công, hoặc `L2` nếu có `CODE_TRACE` + `≥2` động cơ tĩnh độc lập `slither` + `w3goaudit`), `REJECTED` (nếu có guard proof như `verify_guard=true` hoặc `auth_verdict="protected"`), hoặc `UNVERIFIED`.
5. **`REPORT`:** `AgentLoop.finalize_report()` tính `Impact × Likelihood → Severity` và khuyến nghị SWC/OWASP từ [`taxonomy.py`](../veriagent/schemas/taxonomy.py); `ReportGenerator` xuất báo cáo Markdown + JSON nguyên tử kèm telemetry từ `trace.jsonl`.

### 4.2 Chạy trên thư mục dự án Foundry (có ưu tiên `--scope`)

Bạn có thể truyền trực tiếp đường dẫn bất kỳ dự án Foundry nào (hoặc tạo nhanh thư mục mẫu từ `tests\fixtures\vulnerable_vault.sol` dùng `solc 0.8.20`):

```powershell
# Tùy chọn: tạo dự án mẫu 0.8.20 từ fixture
New-Item -ItemType Directory -Force -Path .veriagent\smoke_vault\src | Out-Null
Copy-Item tests\fixtures\vulnerable_vault.sol .veriagent\smoke_vault\src\Vault.sol -Force

$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"
solc-select use 0.8.20

.\.venv\Scripts\python.exe -m veriagent.cli.main audit .veriagent\smoke_vault `
  --mode autonomous `
  --scope src/Vault.sol `
  --objective "Focus on fund-draining vulnerabilities in Vault.sol" `
  --db .veriagent\smoke_vault.sqlite `
  --max-steps 60 `
  --max-recon-steps 6 `
  --max-verify-steps 40 `
  --max-tokens 500000 `
  --max-duration-s 1200 `
  --max-cost 2.0 `
  --report-formats markdown json
```

---

## 5. Chạy tương tác từng bước (`--mode repl`)

Chế độ REPL cho phép kiểm toán viên kiểm soát trực tiếp từng lượt, phê duyệt mọi thao tác có side-effect qua `[REPL Gate]`, gọi trực tiếp MCP tool qua `/run`, và tận dụng bộ nhớ liên phiên `ProjectStore`.

### 5.1 Khởi chạy REPL

```powershell
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:USERPROFILE\go\bin;$env:PATH"
solc-select use 0.4.26

.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode repl `
  --db .veriagent\smartbugs_repl.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-formats markdown json
```

### 5.2 Bảng lệnh tại dấu nhắc `veriagent[<PHASE>]>`

| Lệnh | Chức năng | Ví dụ |
| --- | --- | --- |
| `/scope [files...]` | Xem hoặc đặt phạm vi ưu tiên rồi chạy 1 lượt lập kế hoạch | `/scope src/simple_dao.sol` |
| `/hypo` hoặc `/hypo list` | Liệt kê giả thuyết đã lưu (kèm trạng thái `OPEN`, `IN_PROGRESS`, `STALE`, `CONFIRMED`, `REJECTED`, `UNVERIFIED`) | `/hypo list` |
| `/hypo add <TYPE> <file> [fn] -- <trigger>` | Thêm giả thuyết thủ công (hệ thống tự cấp `HYP-...`) | `/hypo add REENTRANCY src/simple_dao.sol withdraw -- External call before balance update` |
| `/verify <hypothesis_id>` | Đồng bộ hash `.sol`, chuyển sang `VERIFY` và chạy 1 lượt xác minh cho giả thuyết chỉ định | `/verify HYP-01...` |
| `/run <server.tool> <json_args>` | Gọi trực tiếp một MCP tool qua `Orchestrator` (ghi `ToolRun`, `Evidence` và `trace.jsonl`) | `/run w3goaudit.run_scan {"target_path": "."}` |
| `/status` | Đồng bộ lại hash `.sol`, hiển thị `phase`, `executed_steps`, `workspace_epoch`, `tokens`, `cost`, `stale` và trạng thái `CoverageGate` | `/status` |
| `<chỉ dẫn tự do>` | Gửi chỉ dẫn tự nhiên (không bắt đầu bằng `/`) vào `user_instruction` để chạy 1 lượt | `Analyze src/simple_dao.sol and propose hypotheses using propose_hypotheses` |
| `/report` | Đồng bộ hash `.sol`, chốt báo cáo Markdown + JSON và thoát REPL | `/report` |
| `/quit` hoặc `/exit` | Thoát REPL (vẫn chốt tổng kết phiên) | `/quit` |

### 5.3 Cơ chế phê duyệt Human-in-the-loop (`[REPL Gate]` & `DENIED` re-plan)

- **Tool read-only (`readOnlyHint=true`)** như `fs.read_file`, `slither.run_detectors`, `w3goaudit.run_scan`, `w3goaudit.get_auth_and_workflows`: tự động phê duyệt (`APPROVED`).
- **Tool có side-effect (`readOnlyHint=false`)** như `foundry.compile_project`, `fs.write_poc`, `foundry.run_test`, `foundry.run_fuzz_invariant`: xả bộ đệm phím thừa trên Windows TTY rồi hỏi:
  ```text
  [REPL Gate] Execute side-effect tool 'foundry.run_test' (...)? [y/n]:
  ```
  - Gõ `y` / `yes`: thực thi bước.
  - Gõ `n` / `no` hoặc `n: <lý do>`: chặn bước (`DENIED`), nạp lý do vào `execution_feedback` để agent tự re-plan ở lượt tiếp theo.

### 5.4 Kiểm chứng bộ nhớ liên phiên (`ProjectStore`) & phát hiện `STALE`

1. **Phiên 1:** Chạy audit trên `--db .veriagent\smoke_vault.sqlite` và chốt finding (`CONFIRMED L3`).
2. **Phiên 2 (mã nguồn không đổi):** Chạy lại trên cùng `--db`, gõ `/status` và `/hypo list` → `stale=0`, giả thuyết cũ giữ nguyên `CONFIRMED` (`complete=True`), được nạp vào context tầng L5 và không phải xác minh thừa lại.
3. **Phiên 3 (sửa một tệp `.sol`):** Chỉnh sửa 1 dòng trong `src/Vault.sol`, chạy lại hoặc gõ `/status` → hệ thống phát hiện lệch mã băm `sha256`, tăng `workspace_epoch`, đánh dấu giả thuyết bị ảnh hưởng thành `STALE` (`complete=False`). Khi chạy `/verify <HYP-...>`, `CoverageGate` ép chạy lại kiểm chứng mới trên mã nguồn vừa sửa (`REVERIFY_AFTER_STALE`).

Chạy kiểm thử REPL tự động offline (không cần API key):

```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_repl_e2e.py tests/cli/test_mode_controller_repl.py -v
```

---

## 6. Kiểm tra kết quả & Tiêu chí Pass

Sau khi CLI kết thúc (exit code `0`), JSON trên `stdout` chứa khóa `"reports"` trỏ tới báo cáo Markdown và JSON. Kiểm tra 4 hạng mục sau:

1. **Báo cáo kiểm toán (`<report-dir>/<audit_id>_report.md` & `.json`):**
   - Trên `samples\smartbugs\simple_dao.sol`: kỳ vọng phát hiện `REENTRANCY` (`SWC-107`, `CRITICAL`, `L3 CONFIRMED`) và `UNCHECKED_LOW_LEVEL_CALL` (`SWC-104`, `HIGH`, `L3 CONFIRMED`) tại `SimpleDAO::withdraw()`, kèm khuyến nghị vá lỗi cụ thể theo SWC/OWASP.
   - Bảng **Evidence Cross-Check** có đủ `resource_uri` (`veriagent://runs/...`) và `sha256`, không có mục `MISSING`.
   - Mục **Telemetry & Cost** hiển thị `Trace Available: True`, `LLM Calls`, `MCP Calls`, `Tokens > 0`, `Total Cost (USD)`.
2. **Mã nguồn PoC thật trong workspace cô lập:**
   ```powershell
   $latestWs = Get-ChildItem .veriagent\workspaces | Sort-Object LastWriteTime -Descending | Select-Object -First 1
   Get-ChildItem "$($latestWs.FullName)\workspace\test\veriagent_poc"
   Push-Location "$($latestWs.FullName)\workspace"
   forge test -vvv
   Pop-Location
   ```
3. **Nhật ký truy vết (`trace.jsonl`):**
   ```powershell
   $trace = Get-ChildItem .veriagent\workspaces\*\trace.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1
   Get-Content $trace | ConvertFrom-Json | Select-Object event_type, phase, model, full_tool_name, status, cached, error_code, input_tokens, output_tokens, latency_ms, duration_ms | Format-Table
   ```
4. **Build cache & incremental DB:** Lần chạy thứ hai trên cùng hợp đồng sẽ báo `"build_cache_hit": true` trong `execution_summary`, và chạy trên cùng `--db` giữ nguyên các finding ở tệp không thay đổi.

---

## 7. Xử lý sự cố thường gặp (Troubleshooting)

- **`W3GOAUDIT_NOT_FOUND` (`w3goaudit binary not found`)**:
  Cài bằng `go install github.com/th13vn/w3goaudit/cmd/w3goaudit@latest`, thêm `$env:USERPROFILE\go\bin` vào `PATH` hoặc đặt biến `W3GOAUDIT_BIN`.
- **Lỗi HTTP `401 Unauthorized` hoặc thiếu API Key**:
  Kiểm tra file `.env` đã có `VERIAGENT_API_KEY` (hoặc `OPENAI_API_KEY`) chưa; CLI không đọc `ANTHROPIC_API_KEY`.
- **Lỗi HTTP `429` / `502` / `503` hoặc content policy block**:
  Cấu hình thêm `VERIAGENT_FALLBACK_MODELS` trong `.env` để `LLMClient` tự động định tuyến sang model dự phòng (với `429` hết quota/billing thì cần đổi key hoặc nạp gói).
- **`FORGE_UNAVAILABLE` (`forge binary not found in PATH`)**:
  Chạy `$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"` trước khi gọi CLI.
- **Slither báo `InvalidCompilation`**:
  Chuyển `solc-select use <version>` cho khớp với `pragma solidity` của hợp đồng mục tiêu.
- **`POC_LINT_FAILED` hoặc `NO_TESTS_MATCHED`**:
  Xem trường `violations` hoặc `message` trong `trace.jsonl` (`POC_LINT_FAILED` chặn cheatcode cấm / thiếu gọi hàm mục tiêu / thiếu assert; `NO_TESTS_MATCHED` xảy ra khi hàm test không bắt đầu bằng `test` hoặc sai `match_test`).
- **Kết thúc ở `PARTIAL_STOPPED` hoặc finding là `UNVERIFIED`**:
  Tăng `--max-steps` / `--max-verify-steps` / `--max-duration-s`, kiểm tra `trace.jsonl` để xem bước nào bị `COMPILER_ERROR` hoặc `POC_LINT_FAILED` (tối đa `max_poc_repairs = 3` lượt sửa PoC cho mỗi giả thuyết).
