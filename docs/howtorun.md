# Hướng dẫn chạy Smoke Test End-to-End thật (LLM thật + Contract thật)

Tài liệu này hướng dẫn từng bước chạy phiên kiểm toán **End-to-End thật đầu tiên** trên Windows PowerShell: kết nối **LLM thật** (`temperature=0.0`, native tool-calling) qua `stdio` JSON-RPC tới các **MCP server thật** (`fs`, `slither`, `foundry`) để phát hiện, viết Foundry PoC vượt qua **PoC Lint**, chạy `forge test` xác minh mức **`L3` (`CONFIRMED`)**, và xuất báo cáo Markdown + JSON kèm chi phí từ `trace.jsonl`.

---

## 1. Điều kiện tiên quyết & Kiểm tra công cụ nhị phân

Mở **PowerShell** tại thư mục gốc dự án (`c:\HCMUT\4. Senior\Specialized Project\test-project`):

```powershell
# 1. Đưa Foundry (forge, cast, anvil) vào PATH của phiên PowerShell hiện tại
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"

# 2. Đảm bảo solc-select đã cài và chọn đúng phiên bản solc cho hợp đồng mẫu (0.8.20)
solc-select install 0.8.20
solc-select use 0.8.20

# 3. Xác nhận đủ 4 công cụ thực thi
.\.venv\Scripts\python.exe --version
forge --version
slither --version
solc --version
```

> **Lưu ý:** Nếu chưa cài editable package vào `.venv`, chạy:
> ```powershell
> python -m venv .venv
> .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
> ```

---

## 2. Cấu hình LLM thật trong `.env` và nạp vào PowerShell

`veriagent/cli/main.py` đọc cấu hình LLM từ các biến môi trường sau:

| Biến môi trường | Ý nghĩa | Ví dụ |
| --- | --- | --- |
| `VERIAGENT_PROVIDER` | Định dạng API (`openai_compat` hoặc `anthropic`) | `openai_compat` |
| `VERIAGENT_MODEL` | Model ID có hỗ trợ native tool-calling | `gpt-4o`, `gemini-2.5-pro`, `claude-3-7-sonnet-latest` |
| `VERIAGENT_API_KEY` | API key của provider (fallback sang `OPENAI_API_KEY`) | `sk-...` |
| `VERIAGENT_BASE_URL` | Base URL tùy chỉnh (để trống nếu dùng OpenAI/Anthropic gốc) | `https://generativelanguage.googleapis.com/v1beta/openai` |

### Ví dụ nội dung file `.env`

- **Phương án A — OpenAI gốc:**
  ```dotenv
  VERIAGENT_PROVIDER=openai_compat
  VERIAGENT_MODEL=gpt-4o
  VERIAGENT_API_KEY=sk-proj-xxxxxxxxxxxxxxxx
  VERIAGENT_BASE_URL=
  ```

- **Phương án B — Gemini (qua cổng OpenAI-compatible) hoặc OpenRouter:**
  ```dotenv
  VERIAGENT_PROVIDER=openai_compat
  VERIAGENT_MODEL=gemini-2.5-pro
  VERIAGENT_API_KEY=AIzaSyxxxxxxxxxxxxxxxx
  VERIAGENT_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
  ```

- **Phương án C — Anthropic Claude:**
  ```dotenv
  VERIAGENT_PROVIDER=anthropic
  VERIAGENT_MODEL=claude-3-7-sonnet-latest
  VERIAGENT_API_KEY=sk-ant-xxxxxxxxxxxxxxxx
  VERIAGENT_BASE_URL=
  ```

### Nạp `.env` vào phiên PowerShell hiện tại

Từ phiên bản hiện tại, `veriagent/cli/main.py` **tự động nạp file `.env`** ở thư mục làm việc hiện tại bằng `python-dotenv` (`override=False`, không ghi đè biến đã export sẵn trong shell). Bạn chỉ cần sao chép `.env.example` sang `.env` rồi điền `VERIAGENT_API_KEY`:

```powershell
Copy-Item .env.example .env
```

Nếu muốn nạp thủ công vào PowerShell để kiểm tra nhanh trước khi chạy (tùy chọn):

```powershell
Get-Content .env | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        [System.Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), 'Process')
    }
}
Write-Host "Provider=$env:VERIAGENT_PROVIDER | Model=$env:VERIAGENT_MODEL | KeySet=$([bool]$env:VERIAGENT_API_KEY)"
```

---

## 3. Tạo cấu hình MCP dành cho Smoke Test

Trong `mcp_servers.json` gốc, các server `w3goaudit`, `ocr`, `onchain` đang để `"enabled": true` nhưng hiện kho mã mới cài đặt 3 MCP server cốt lõi là `fs`, `slither`, và `foundry`. Vì `McpClientHub.list_tools()` khởi tạo toàn bộ server đang bật, bạn cần tạo một file cấu hình riêng trong `.veriagent/` (thư mục này đã có trong `.gitignore`) chỉ bật 3 server hiện có:

```powershell
New-Item -ItemType Directory -Force -Path .veriagent | Out-Null

@'
{
  "$schema": "https://modelcontextprotocol.io/schemas/mcp-servers.json",
  "mcpServers": {
    "fs": {
      "transport": "stdio",
      "command": "python",
      "args": ["-m", "veriagent.mcp_servers.fs_server"],
      "env": {},
      "enabled": true,
      "description": "Workspace-scoped file exploration, search, symbol lookup, and PoC writer"
    },
    "slither": {
      "transport": "stdio",
      "command": "python",
      "args": ["-m", "veriagent.mcp_servers.slither_server"],
      "env": {},
      "enabled": true,
      "description": "Slither AST, inheritance/call graphs, detectors, and finding queries"
    },
    "foundry": {
      "transport": "stdio",
      "command": "python",
      "args": ["-m", "veriagent.mcp_servers.foundry_server"],
      "env": {
        "FOUNDRY_FFI": "false"
      },
      "enabled": true,
      "description": "Foundry compiler, PoC lint + forge test runner, fuzzing, and storage layout"
    }
  }
}
'@ | Set-Content -Encoding UTF8 .veriagent\mcp_servers.smoke.json
```

> `McpClientHub` tự động ánh xạ `"command": "python"` sang đúng interpreter đang chạy (`.\.venv\Scripts\python.exe`).

---

## 4. Chuẩn bị hợp đồng Foundry đầu tiên (`.veriagent/smoke_vault`)

Không truyền trực tiếp thư mục `tests/fixtures/` vào CLI để tránh làm bẩn mã nguồn gốc khi MCP server `fs.write_poc` ghi bài test khai thác vào `test/veriagent_poc/`. Hãy tạo một Foundry project cô lập từ hợp đồng mẫu `vulnerable_vault.sol` (chứa lỗi **Reentrancy** ở hàm `Vault.withdraw`):

```powershell
# 1. Tạo cấu trúc project Foundry cô lập
New-Item -ItemType Directory -Force -Path .veriagent\smoke_vault\src, .veriagent\smoke_vault\test | Out-Null
Copy-Item tests\fixtures\vulnerable_vault.sol .veriagent\smoke_vault\src\Vault.sol -Force

# 2. Tạo foundry.toml khớp phiên bản solc 0.8.20 và khóa FFI
@'
[profile.default]
src = "src"
out = "out"
libs = ["lib"]
test = "test"
solc_version = "0.8.20"
ffi = false
'@ | Set-Content -Encoding UTF8 .veriagent\smoke_vault\foundry.toml

# 3. Cài đặt forge-std để PoC của LLM import được "forge-std/Test.sol"
Push-Location .veriagent\smoke_vault
forge install foundry-rs/forge-std --no-git
forge build
slither .
Pop-Location
```

Nếu `forge build` trả về thành công và `slither .` in ra cảnh báo `reentrancy-eth` trên `Vault.withdraw(uint256)`, môi trường hợp đồng đã sẵn sàng 100%.

---

## 5. Chạy Smoke Test End-to-End

Lưu ý: dự án gọi CLI qua module Python `.\.venv\Scripts\python.exe -m veriagent.cli.main` (chưa đăng ký binary `veriagent` toàn cục).

### Cách A — Chạy tự động hoàn toàn (`--mode autonomous`, khuyên dùng)

```powershell
.\.venv\Scripts\python.exe -m veriagent.cli.main audit .veriagent\smoke_vault `
  --mode autonomous `
  --mcp-config .veriagent\mcp_servers.smoke.json `
  --db .veriagent\smoke_store.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-dir .veriagent\smoke_vault\reports `
  --report-formats markdown json
```

Trong quá trình chạy, VeriAgent sẽ tự động đi qua 5 pha:
1. **`SCOPING`**: Liệt kê cấu trúc dự án (`fs.list_project`, `foundry.compile_project`).
2. **`RECON`**: Quét toàn cục bằng tất cả tool có pha `RECON` (`slither.get_ast`, `slither.get_inheritance_graph`, `slither.get_call_graph`, `slither.run_detectors`).
3. **`HYPOTHESIS`**: LLM gọi meta-tool `propose_hypotheses` đề xuất giả thuyết `REENTRANCY` tại `src/Vault.sol` (`Vault.withdraw`).
4. **`VERIFY`**:
   - Chạy đủ các nhóm capability bắt buộc theo thứ tự `stage` (`ICoverageGate`).
   - Ghi file PoC vào `.veriagent/smoke_vault/test/veriagent_poc/` qua `fs.write_poc`.
   - Kiểm tra trung thực qua `poc_lint.py` (chặn `vm.store`, `vm.etch`, `vm.ffi`, `vm.prank` giả mạo `owner`/`admin`) rồi chạy `forge test -vvvv --json` qua `foundry.run_test`.
   - `VerdictEngine` tự động tính `verification_level = L3` và chốt `status = CONFIRMED`.
5. **`REPORT`**: `ReportGenerator` kết xuất báo cáo Markdown + JSON kèm thống kê token/chi phí từ `trace.jsonl`.

### Cách B — Chạy tương tác từng bước (`--mode repl`)

Chế độ REPL cho phép kiểm toán viên điều khiển trực tiếp từng bước, kiểm tra trạng thái `ICoverageGate`, phê duyệt thủ công trước mọi tool có side-effect (`fs.write_poc`, `foundry.run_test`), và tận dụng bộ nhớ liên phiên `project_store.sqlite`.

#### 1. Khởi chạy phiên REPL

```powershell
.\.venv\Scripts\python.exe -m veriagent.cli.main audit .veriagent\smoke_vault `
  --mode repl `
  --mcp-config .veriagent\mcp_servers.smoke.json `
  --db .veriagent\smoke_store.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-dir .veriagent\smoke_vault\reports `
  --report-formats markdown json
```

> CLI tự động sao chép `.veriagent\smoke_vault` sang workspace cô lập `.veriagent\workspaces\<audit_id>\workspace\` (không sửa trực tiếp thư mục nguồn), đồng thời đồng bộ mã băm `sha256` của toàn bộ file `.sol` vào `--db`.

#### 2. Bảng lệnh REPL đầy đủ (tại dấu nhắc `veriagent[<PHASE>]>`)

| Lệnh | Chức năng | Ví dụ |
| --- | --- | --- |
| `/scope [files...]` | Xem hoặc đặt phạm vi ưu tiên rồi chạy 1 lượt lập kế hoạch | `/scope src/Vault.sol` |
| `/hypo` hoặc `/hypo list` | Liệt kê tất cả giả thuyết đã lưu (kèm trạng thái `OPEN`, `CONFIRMED`, `STALE`...) | `/hypo list` |
| `/hypo add <TYPE> <file> [fn] -- <trigger>` | Thêm giả thuyết thủ công vào `project_store.sqlite` (hệ thống tự cấp `HYP-...`) | `/hypo add REENTRANCY src/Vault.sol withdraw -- External call before state update` |
| `/verify <hypothesis_id>` | Chuyển sang pha `VERIFY` và chạy 1 lượt xác minh cho giả thuyết chỉ định | `/verify HYP-01...` |
| `/run <server.tool> <json_args>` | Gọi trực tiếp một MCP tool qua `Orchestrator` (ghi `ToolRun`, `Evidence` & `trace.jsonl`) | `/run slither.run_detectors {"target_path": "."}` |
| `/status` | Đồng bộ lại hash `.sol`, hiển thị `phase`, `steps`, `epoch`, `tokens`, `cost`, `hypotheses`, `stale` và trạng thái `CoverageGate` | `/status` |
| `<chỉ dẫn tự do>` | Gửi chỉ dẫn tự nhiên không bắt đầu bằng `/` để chạy 1 lượt agent | `Focus on reentrancy in withdraw() using read-only checks` |
| `/report` | Chốt báo cáo (Markdown + JSON) và thoát REPL | `/report` |
| `/quit` hoặc `/exit` | Thoát phiên REPL (vẫn chốt tổng kết phiên) | `/quit` |

#### 3. Cơ chế phê duyệt Human-in-the-loop (`[y/n]` & `DENIED` re-plan)

- **Tool read-only (`readOnlyHint=true`)** như `fs.read_file`, `slither.run_detectors`: được tự động phê duyệt (`APPROVED`).
- **Tool có side-effect (`readOnlyHint=false`)** như `foundry.compile_project`, `fs.write_poc`, `foundry.run_test`: hệ thống xả bộ đệm bàn phím thừa (Windows TTY), dừng lại và hỏi:
  ```text
  [REPL Gate] Execute side-effect tool 'foundry.run_test' (...)? [y/n]:
  ```
  - Nhập `y` / `yes` rồi Enter: cho phép thực thi.
  - Nhập `n` / `no` (hoặc kèm lý do `n: do not run forge yet`): lệnh **không bị thực thi**, hệ thống ghi nhận trạng thái `DENIED` và nạp lý do vào `execution_feedback` để lượt tiếp theo agent tự động re-plan bước thay thế.
  - Nếu nhấn Enter rỗng, hệ thống hỏi lại để tránh từ chối nhầm do ký tự xuống dòng thừa khi copy/paste.

#### 4. Ví dụ thực tế: Chạy REPL trên SmartBugs (`samples\smartbugs\simple_dao.sol`)

File mẫu `samples\smartbugs\simple_dao.sol` (`pragma solidity ^0.4.2`, chứa lỗi **Reentrancy** ở `SimpleDAO.withdraw`) được CLI tự động copy và auto-scaffold Foundry offline (multi-solc `0.4.26` + `0.8.x` + vendored `forge-std`):

```powershell
# 1. Thiết lập PATH Foundry và solc 0.4.x cho Slither
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"
solc-select install 0.4.26
solc-select use 0.4.26

# 2. Khởi chạy phiên REPL trực tiếp trên file đơn .sol
.\.venv\Scripts\python.exe -m veriagent.cli.main audit samples\smartbugs\simple_dao.sol `
  --mode repl `
  --mcp-config .veriagent\mcp_servers.smoke.json `
  --db .veriagent\smartbugs_store.sqlite `
  --max-steps 40 `
  --max-cost 2.0 `
  --report-dir .veriagent\smartbugs_reports `
  --report-formats markdown json
```

Trong dấu nhắc REPL, bạn có thể chọn **1 trong 2 cách**:

- **Cách 1 — Thêm giả thuyết nhanh và xác minh ngay:**
  ```text
  veriagent[SCOPING]> /scope src/simple_dao.sol
  veriagent[SCOPING]> /hypo add REENTRANCY src/simple_dao.sol withdraw -- External call.value before credit[msg.sender] -= amount
  veriagent[SCOPING]> /hypo list
  veriagent[SCOPING]> /verify <HYP-...>
  ```
  *(Khi hiện `[REPL Gate]` cho `fs.write_poc` và `foundry.run_test`, gõ `y` rồi Enter; có thể gõ thêm chỉ dẫn tự do hoặc `/run foundry.run_test {"project_root": ".", "match_path": "test/veriagent_poc/PoC_<HYP-...>.t.sol", "hypothesis_id": "<HYP-...>"}` để chạy thẳng `forge test`)*
  ```text
  veriagent[VERIFY]> /status
  veriagent[VERIFY]> /report
  ```

- **Cách 2 — Để VeriAgent tự suy luận & đề xuất giả thuyết qua các pha (`SCOPING` → `RECON` → `HYPOTHESIS`):**
  ```text
  veriagent[SCOPING]> Finish scoping and transition to RECON
  veriagent[RECON]> Run all reconnaissance and static analysis tools on src/simple_dao.sol
  veriagent[HYPOTHESIS]> Analyze src/simple_dao.sol and propose concrete vulnerability hypotheses using propose_hypotheses
  veriagent[HYPOTHESIS]> /hypo list
  veriagent[HYPOTHESIS]> /verify <HYP-...>
  veriagent[VERIFY]> /report
  ```

#### 5. Kịch bản kiểm chứng bộ nhớ liên phiên (`project_store.sqlite`) & phát hiện `STALE`

1. **Phiên 1 (tạo và lưu finding):** Khởi chạy lệnh REPL ở mục 1, chạy `/scope src/Vault.sol` → `/hypo add ...` → `/verify <HYP-...>` (bấm `y` để duyệt PoC) → `/report`. Finding (`CONFIRMED`, `L3`) và `Evidence` được lưu vào `.veriagent\smoke_store.sqlite`.
2. **Phiên 2 (code chưa đổi):** Chạy lại đúng lệnh REPL trên cùng `--db .veriagent\smoke_store.sqlite`, gõ `/status` và `/hypo list`:
   - `stale=0`, giả thuyết cũ giữ nguyên `CONFIRMED` (`complete=True`), được nạp lại vào context L5 và **không cần verify thừa lại**.
3. **Phiên 3 (sửa 1 dòng trong `src/Vault.sol`):** Chỉnh sửa 1 dòng trong `.veriagent\smoke_vault\src\Vault.sol`, sau đó chạy lại REPL (hoặc gõ `/status` nếu sửa trực tiếp trong workspace đang mở):
   - Hệ thống phát hiện thay đổi mã băm `sha256`, tăng `workspace_epoch`, và tự động chuyển giả thuyết liên quan sang `STALE` (`complete=False`).
   - Khi chạy `/verify <HYP-...>`, `CoverageGate` không tái sử dụng kết quả/PoC cũ của Phiên 1 mà buộc chạy xác minh mới trên mã nguồn đã chỉnh sửa.

#### 6. Chạy bộ test REPL tự động (offline, không tốn API key)

Để kiểm chứng nhanh toàn bộ luồng REPL (bao gồm bộ nhớ liên phiên, phát hiện `STALE`, tất cả lệnh `/scope`, `/hypo`, `/verify`, `/run`, `/status`, `/report` và `DENIED` re-plan):

```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_repl_e2e.py tests/cli/test_mode_controller_repl.py -v
```

---

## 6. Kiểm tra kết quả & Tiêu chí Pass của Smoke Test

Sau khi lệnh kết thúc (exit code `0`), màn hình in ra JSON tổng kết có trường `"reports"`. Kiểm tra 4 đầu mục sau để xác nhận hệ thống đạt Smoke Test:

1. **Báo cáo kiểm toán (`.veriagent\smoke_vault\reports\<audit_id>_report.md` & `.json`):**
   ```powershell
   Get-ChildItem .veriagent\smoke_vault\reports
   ```
   - Có phát hiện `REENTRANCY` (`SWC-107`) tại `Vault::withdraw()`.
   - `Status` là `CONFIRMED` và `Verification Level` là `L3` (hoặc `L2` + `L1` nếu PoC gặp giới hạn bước).
   - Bảng **Evidence Cross-Check** có đầy đủ `resource_uri` (`veriagent://runs/...`) và mã băm `sha256`, không có dòng `MISSING`.
   - Mục **Telemetry & Cost** hiển thị `Trace Available: True`, tổng số `LLM Calls`, `MCP Calls`, và `Tokens > 0`.

2. **Mã nguồn PoC thật do Agent sinh ra (trong workspace cô lập của phiên audit):**
   ```powershell
   Get-ChildItem .veriagent\workspaces\*\workspace\test\veriagent_poc -ErrorAction SilentlyContinue
   ```
   Bạn có thể tự chạy lại độc lập để kiểm chứng:
   ```powershell
   $latestWs = Get-ChildItem .veriagent\workspaces | Sort-Object LastWriteTime -Descending | Select-Object -First 1
   Push-Location "$($latestWs.FullName)\workspace"
   forge test -vvv
   Pop-Location
   ```

3. **Nhật ký truy vết (`trace.jsonl`):**
   ```powershell
   Get-ChildItem .veriagent\workspaces\*\trace.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1
   ```
   Mỗi dòng JSONL ghi rõ `llm_call` (`model`, `temperature: 0.0`, `prompt_hash`, `input_tokens`, `output_tokens`, `latency_ms`) và `mcp_call` (`full_tool_name`, `args_hash`, `status`, `duration_ms`).

4. **Kiểm tra tính tăng dần liên phiên (Incremental SQLite Store — tùy chọn):**
   Chạy lại đúng lệnh ở Mục 5 lần thứ hai giữ nguyên `--db .veriagent\smoke_store.sqlite`: các file `.sol` không đổi mã băm `sha256` sẽ giữ nguyên kết quả trước đó trong `ProjectStore`, chứng minh cơ chế cache & incremental audit (ADR D6) hoạt động đúng.

---

## 7. Xử lý sự cố thường gặp (Troubleshooting)

- **`ModuleNotFoundError: No module named 'veriagent.mcp_servers.w3goaudit_server'`**:
  Bạn chưa truyền `--mcp-config .veriagent\mcp_servers.smoke.json` (đang dùng `mcp_servers.json` mặc định có bật các server chưa cài đặt).
- **Lỗi HTTP `401 Unauthorized` hoặc thiếu API Key**:
  Cửa sổ PowerShell mới chưa chạy đoạn lệnh nạp `.env` ở Mục 2, hoặc bạn đặt `ANTHROPIC_API_KEY` thay vì `VERIAGENT_API_KEY` (CLI hiện chỉ đọc `VERIAGENT_API_KEY` và fallback sang `OPENAI_API_KEY`).
- **`FORGE_UNAVAILABLE` (`forge binary not found in PATH`)**:
  Chạy lại `$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"` trước khi gọi CLI.
- **`slither` báo lỗi biên dịch `InvalidCompilation`**:
  Kiểm tra phiên bản `solc` đang kích hoạt bằng `solc --version` và chuyển về phiên bản khớp pragma hợp đồng (`solc-select use 0.8.20`).
- **Kết thúc ở trạng thái `PARTIAL_STOPPED` hoặc finding chỉ đạt `UNVERIFIED`**:
  Tăng `--max-steps` lên `50–60` để LLM có đủ lượt sửa lỗi biên dịch/lint PoC (tối đa `max_poc_repairs = 3` lần sửa PoC cho mỗi giả thuyết), hoặc mở `.veriagent\workspaces\<audit_id>\trace.jsonl` xem bước MCP nào trả về `POC_LINT_FAILED` / `COMPILER_ERROR`.
