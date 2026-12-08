# Báo cáo So sánh Tổng hợp các Baseline trên Benchmark 1 — SmartBugs Curated (ICSE 69: Các lỗ hổng kinh điển)

---

## 1. Phạm vi & Thiết kế Thực nghiệm Benchmark 1

- **Tập dữ liệu Benchmark 1:** **SmartBugs Curated — tập con ICSE 2020** gồm **69 smart contracts** (`Solidity 0.4.0 – 0.4.25`) với **114 vị trí lỗ hổng Ground Truth** thuộc **10 nhóm DASP Top 10** (*access_control, arithmetic, bad_randomness, denial_of_service, front_running, reentrancy, short_addresses, time_manipulation, unchecked_low_level_calls, other*).
- **Chống rò rỉ nhãn (Blind Protocol):** Nhóm công cụ truyền thống chạy trực tiếp trên `dataset_icse69/` (bỏ qua tên file và comment khi biên dịch); nhóm LLM chạy trên bản ẩn danh `dataset_icse69_blind/` (`contract_01.sol` → `contract_69.sol`, xóa sạch 100% comment gồm `@vulnerable_at_lines` và `<yes> <report>`, bảo toàn tuyệt đối số dòng gốc).
- **Cấu trúc phân nhóm Baseline:**
  - **Baseline 1 (Chạy công cụ thủ công / Truyền thống):** `Slither v0.11.6`, `W3GoAudit v0.8.0`, `Mythril v0.24.8` *(kèm ghi nhận khảo sát `Foundry forge lint` và `Echidna`)*.
  - **Baseline 2 (Dựa trên LLM — cùng model `gpt-6.2-sol`):** `LLM Chat Thuần` (Zero-shot Single-turn) và `Alibaba OpenCodeReview (OCR)` (AI Code Review Agent ngoài ngành).

---

## 2. So sánh Nội bộ Baseline 1 — Các Công cụ Truyền thống

### 2.1. Tổng quan Hiệu năng & Độ chính xác
| Chỉ số | Slither (Static Analysis) | W3GoAudit (WQL Rule-based) | Mythril (Symbolic Execution) |
|---|---:|---:|---:|
| **Phương pháp cốt lõi** | Phân tích tĩnh (SlithIR / CFG / 102 detectors) | Phân tích AST + WQL (`solast-go` / 20 templates) | Thực thi biểu tượng + Z3 SMT Solver (SWC) |
| **Tỉ lệ chạy thành công** | **69/69 (100%)** | **69/69 (100%)** | 67/69 (97.1% — 1 error, 1 timeout) |
| **Tổng thời gian chạy** | 124.19s (~2.1 phút) | **14.90s** | 2875.04s (~47.9 phút) |
| **Thời gian TB / contract** | 1.502s | **0.208s** | 38.374s |
| **Chi phí API** | \$0 | \$0 | \$0 |
| **Contract-level (Micro) — P / R / F1** | **39.5%** / 46.4% / 42.7% | 33.9% / 27.5% / 30.4% | 36.6% / **59.4%** / **45.3%** |
| **Contract-level (Macro) — P / R / F1** | 29.7% / **54.3%** / 36.3% | 17.7% / 25.7% / 18.0% | **36.4%** / 46.9% / **37.4%** |
| **Contract-level (TP / FP / FN)** | 32 / 49 / 37 | 19 / **37** / 50 | **41** / 71 / **28** |
| **Line-level (Micro) — P / R / F1** | **28.8%** / **38.6%** / **33.0%** | 25.3% / 16.7% / 20.1% | 19.6% / 31.6% / 24.2% |
| **Line-level (TP / FP / FN)** | **44** / 109 / **70** | 19 / **56** / 95 | 36 / 148 / 78 |

### 2.2. So sánh F1-Score theo 10 nhóm DASP Top 10 (Contract-level — Baseline 1)
| Category (GT) | Slither | W3GoAudit | Mythril | Công cụ dẫn đầu Baseline 1 |
|---|---:|---:|---:|---|
| `access_control` (18) | 42.4% | 41.4% | **66.7%** | Mythril (Recall 72.2%) |
| `arithmetic` (14) | 0.0% | 0.0% | **66.7%** | Mythril (Recall 85.7%) |
| `bad_randomness` (8) | 37.5% | **46.2%** | 36.4% | W3GoAudit (Precision 60.0%) |
| `denial_of_service` (6) | **40.0%** | 0.0% | 22.2% | Slither (Recall 66.7%) |
| `front_running` (4) | 0.0% | 0.0% | **9.5%** | Mythril (Recall 25.0%, FP cao) |
| `reentrancy` (7) | **87.5%** | 35.3% | 75.0% | Slither (Recall 100%, P 77.8%) |
| `short_addresses` (1) | 0.0% | 0.0% | 0.0% | Không công cụ nào bắt được |
| `time_manipulation` (4) | **44.4%** | 0.0% | 40.0% | Slither (Recall 100%) |
| `unchecked_low_level_calls` (4) | **61.5%** | 57.1% | 50.0% | Slither (Recall 100%) |
| `other` (3) | **50.0%** | 0.0% | 7.7% | Slither (Recall 100%) |

### 2.3. Nhận xét Baseline 1
- **Tính bổ trợ rõ rệt giữa Phân tích Tĩnh và Thực thi Biểu tượng:**
  - **Slither** vượt trội về tốc độ (**1.50s/contract**), định vị dòng tốt nhất nhóm truyền thống (**Line-level F1 = 33.0%**) và đạt **100% Recall** ở 4 nhóm (`reentrancy`, `time_manipulation`, `unchecked_low_level_calls`, `other`), nhưng **hoàn toàn mù** ở `arithmetic` (0%) và `front_running` (0%).
  - **Mythril** đạt **Contract-level Recall (59.4%) và F1 (45.3%) cao nhất Baseline 1** nhờ giải ràng buộc Z3 bắt tốt `arithmetic` (85.7% Recall) và `access_control` (72.2% Recall), đồng thời sinh được bằng chứng `tx_sequence`; đổi lại **chậm gấp ~25 lần Slither** (38.37s/contract), dễ gặp path explosion trên hợp đồng lớn (`spank_chain_payment.sol` timeout) và phát sinh nhiều FP ở `SWC-110` (55 cảnh báo).
  - **W3GoAudit** nhanh nhất toàn bộ thực nghiệm (**0.208s/contract**, không cần `solc`), bắt tốt `unchecked_low_level_calls` (100% Recall) và `bad_randomness` (60% Precision), nhưng bộ 20 template hiện tại hướng về Solidity hiện đại (`0.8+`) nên độ phủ trên `0.4.x` còn hẹp (0% ở 6/10 nhóm).
- **Ghi nhận khảo sát thêm công cụ truyền thống khác:**
  - **Foundry (`forge lint` v1.10.1):** Trình phân tích Solar chỉ hỗ trợ Solidity `>= 0.8.0` → không tương thích trên SmartBugs Curated `0.4.x` (0/69).
  - **Trail of Bits Echidna:** Property-based fuzzer không có bộ detector DASP tự động; chế độ `overflow` chỉ hỗ trợ `>= 0.8.0`, còn chế độ `assertion` chỉ có **7/69** hợp đồng chứa sẵn lệnh `assert()`.

---

## 3. So sánh Nội bộ Baseline 2 — Các Phương pháp Dựa trên LLM

Cả hai phương pháp đều chạy trên **cùng tập blind (`dataset_icse69_blind/`)** và **cùng model `gpt-6.2-sol`** (`\$2/1M` input, `\$0.10/1M` cache read, `\$10/1M` output) để cô lập hoàn toàn ảnh hưởng của kiến trúc hệ thống.

### 3.1. Tổng quan Hiệu năng, Chi phí & Độ chính xác
| Chỉ số | LLM Chat Thuần (Zero-shot Single-turn) | Alibaba OpenCodeReview (`ocr` Agent) | Chênh lệch (`OCR` vs `LLM Chat`) |
|---|---:|---:|---|
| **Kiến trúc** | 1 lượt prompt duy nhất, không tool/agent | Pipeline tất định + LLM Agent + bộ rules | Thêm tầng pipeline/agent |
| **Tỉ lệ chạy thành công** | **69/69 (100%)** | **69/69 (100%)** | Ngang nhau |
| **Tổng thời gian chạy** | **593.70s** (~9.9 phút) | 1489.20s (~24.8 phút) | Chậm hơn `2.5×` |
| **Thời gian TB / contract** | **8.604s** | 21.583s | Chậm hơn `2.5×` |
| **Tổng token tiêu thụ** | **94,656** (In: 72,463 \| Out: 22,193) | 734,309 (In: 686,876 \| Cache: 217,088 \| Out: 47,433) | Tốn token hơn `7.8×` |
| **Tổng chi phí ước tính** | **\$0.3669** (~**\$0.0053**/contract) | \$1.43 (~**\$0.0207**/contract) | Đắt hơn `3.9×` |
| **Contract-level (Micro) — P / R / F1** | 42.5% / **94.2%** / 58.6% | **69.7%** / 89.9% / **78.5%** | **+27.2% Precision, +19.9% F1** |
| **Contract-level (Macro) — P / R / F1** | 51.4% / **91.0%** / 62.3% | **65.6%** / 78.9% / **69.3%** | **+14.2% Precision, +7.0% F1** |
| **Contract-level (TP / FP / FN)** | **65** / 88 / **4** | 62 / **27** / 7 | **Giảm 69.3% số FP** (88 → 27) |
| **Line-level (Micro) — P / R / F1** | 39.8% / **84.2%** / **54.1%** | **53.8%** / 50.0% / 51.8% | +14.0% Precision, -34.2% Recall |
| **Line-level (TP / FP / FN)** | **96** / 145 / **18** | 57 / **49** / 57 | **Giảm 66.2% số FP** (145 → 49) |

### 3.2. So sánh F1-Score theo 10 nhóm DASP Top 10 (Contract-level — Baseline 2)
| Category (GT) | LLM Chat Thuần | Alibaba OCR | Ghi nhận nổi bật |
|---|---:|---:|---|
| `access_control` (18) | 73.5% | **87.8%** | Cả 2 đạt 100% Recall; OCR giảm FP từ 13 → 5 |
| `arithmetic` (14) | 66.7% | **86.7%** | Cả 2 đạt 92.9% Recall; OCR giảm FP từ 12 → 3 |
| `bad_randomness` (8) | **76.2%** | 70.0% | LLM Chat đạt 100% Recall (8/8) vs OCR 87.5% (7/8) |
| `denial_of_service` (6) | 37.5% | **62.5%** | LLM Chat bị 20 FP (P 23.1%) vs OCR chỉ 5 FP |
| `front_running` (4) | 66.7% | **75.0%** | OCR Precision 75.0% vs LLM Chat 50.0% |
| `reentrancy` (7) | **87.5%** | 77.8% | Cả 2 đạt 100% Recall; LLM Chat chỉ 2 FP |
| `short_addresses` (1) | **100.0%** | 0.0% | LLM Chat nhận diện được nhờ có danh sách DASP trong prompt |
| `time_manipulation` (4) | 50.0% | **66.7%** | Cả 2 đạt 50% Recall; OCR đạt 100% Precision (0 FP) |
| `unchecked_low_level_calls` (4) | 50.0% | **66.7%** | Cả 2 đạt 100% Recall; OCR giảm FP từ 8 → 4 |
| `other` (3) | 14.8% | **100.0%** | LLM Chat bị 22 FP ở `other`; OCR đạt 3 TP / 0 FP |

### 3.3. Nhận xét Baseline 2
- **Đánh đổi điển hình giữa "Báo rộng" (LLM Chat Thuần) và "Lọc kỹ" (Alibaba OCR):**
  - **LLM Chat Thuần** cực kỳ rẻ (**\$0.37**), nhanh (**8.6s/contract**), đạt **Recall cao nhất ở cả Contract-level (94.2%) lẫn Line-level (84.2%)**, nhưng bị hội chứng **báo tràn lan (over-reporting)**: sinh tới **88 FP** (Contract) và **145 FP** (Line), đặc biệt ở `other` (22 FP) và `denial_of_service` (20 FP), khiến kiểm toán viên dễ mệt mỏi vì nhiễu (alert fatigue).
  - **Alibaba OCR** dùng **cùng 1 model `gpt-6.2-sol`** nhưng nhờ pipeline phân tích & kiểm duyệt theo cấu trúc code review, đã **giảm gần 70% số lượng False Positive** (từ 88 → 27 ở Contract-level và 145 → 49 ở Line-level), đẩy **Contract-level F1 tăng vọt từ 58.6% → 78.5%** (+19.9%), dù tốn chi phí cao hơn `3.9×` (**\$1.43**) và có xu hướng chỉ gắn comment ở vị trí nguyên nhân gốc thay vì liệt kê đủ mọi dòng lặp lại (làm giảm Line-level Recall xuống 50.0%).

---

## 4. So sánh Tổng thể Toàn bộ 5 Baseline trên Benchmark 1

### 4.1. Bảng Tổng hợp Toàn diện (Hiệu năng — Chi phí — Độ chính xác)
| Công cụ | Nhóm | Thành công | Thời gian TB | Chi phí (69 file) | Contract Micro P / R / **F1** | Contract Macro **F1** | Line Micro P / R / **F1** | Line Macro **F1** |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **W3GoAudit** | Baseline 1 (Static) | 69/69 | **0.21s** | **\$0** | 33.9% / 27.5% / **30.4%** | 18.0% | 25.3% / 16.7% / **20.1%** | 11.5% |
| **Slither** | Baseline 1 (Static) | 69/69 | 1.50s | **\$0** | 39.5% / 46.4% / **42.7%** | 36.3% | 28.8% / 38.6% / **33.0%** | 26.8% |
| **Mythril** | Baseline 1 (Symbolic) | 67/69 | 38.37s | **\$0** | 36.6% / 59.4% / **45.3%** | 37.4% | 19.6% / 31.6% / **24.2%** | 20.9% |
| **LLM Chat Thuần** | Baseline 2 (LLM) | 69/69 | 8.60s | \$0.37 | 42.5% / **94.2%** / **58.6%** | 62.3% | 39.8% / **84.2%** / **54.1%** | **58.3%** |
| **Alibaba OCR** | Baseline 2 (AI Agent) | 69/69 | 21.58s | \$1.43 | **69.7%** / 89.9% / **78.5%** | **69.3%** | **53.8%** / 50.0% / **51.8%** | 48.6% |

### 4.2. Ma trận So sánh F1-Score theo 10 nhóm DASP Top 10 (Contract-level)
| Category (GT) | W3GoAudit | Slither | Mythril | LLM Chat Thuần | Alibaba OCR |
|---|---:|---:|---:|---:|---:|
| `access_control` (18) | 41.4% | 42.4% | 66.7% | 73.5% | **87.8%** |
| `arithmetic` (14) | 0.0% | 0.0% | 66.7% | 66.7% | **86.7%** |
| `bad_randomness` (8) | 46.2% | 37.5% | 36.4% | **76.2%** | 70.0% |
| `denial_of_service` (6) | 0.0% | 40.0% | 22.2% | 37.5% | **62.5%** |
| `front_running` (4) | 0.0% | 0.0% | 9.5% | 66.7% | **75.0%** |
| `reentrancy` (7) | 35.3% | **87.5%** | 75.0% | **87.5%** | 77.8% |
| `short_addresses` (1) | 0.0% | 0.0% | 0.0% | **100.0%** | 0.0% |
| `time_manipulation` (4) | 0.0% | 44.4% | 40.0% | 50.0% | **66.7%** |
| `unchecked_low_level_calls` (4) | 57.1% | 61.5% | 50.0% | 50.0% | **66.7%** |
| `other` (3) | 0.0% | 50.0% | 7.7% | 14.8% | **100.0%** |
| **OVERALL (Micro F1)** | **30.4%** | **42.7%** | **45.3%** | **58.6%** | **78.5%** |

### 4.3. Tổng kết Đánh giá & Hàm ý Thiết kế cho Đồ án

1. **Hiệu năng của Baseline 1 (Truyền thống) vs Baseline 2 (LLM) trên Benchmark 1:**
   - **Độ phủ & F1:** Nhóm LLM vượt trội rõ rệt về độ phủ lỗ hổng so với từng công cụ truyền thống đơn lẻ — **Alibaba OCR** dẫn đầu **Contract-level F1 (78.5%)** và **Precision (69.7%)**, còn **LLM Chat Thuần** dẫn đầu **Recall (94.2% Contract / 84.2% Line)** và **Line-level F1 (54.1%)**. Trong khi đó, công cụ truyền thống tốt nhất là **Mythril** đạt **45.3% Contract F1** và **Slither** đạt **33.0% Line F1**.
   - **Tốc độ & Chi phí:** Công cụ tĩnh (**W3GoAudit 0.21s**, **Slither 1.50s**) miễn phí (\$0), tất định (deterministic) và nhanh hơn nhóm LLM từ **5–100 lần**. Mythril tuy miễn phí nhưng là công cụ **chậm nhất toàn bộ thực nghiệm (38.37s/contract)**, thậm chí chậm hơn cả hai phương pháp LLM.
   - **Bằng chứng thực thi (Verifiability):** Chỉ **Mythril** sinh được chuỗi giao dịch khai thác (`tx_sequence`) đã được bộ giải Z3 kiểm chứng; cả **LLM Chat Thuần** lẫn **Alibaba OCR** đều chỉ đưa ra suy luận văn bản và không tự chứng minh được lỗ hổng khai thác được trên EVM.

2. **Threats to Validity cần lưu ý trên Benchmark 1:**
   - Dù đã áp dụng quy trình **blind dataset** (`dataset_icse69_blind/`) xóa sạch comment và ẩn tên file, SmartBugs Curated là tập dữ liệu công khai kinh điển từ năm 2020 (hợp đồng nhỏ, đơn file, Solidity `0.4.x`), nên mô hình LLM nền có thể hưởng lợi từ **training data contamination** (đã gặp mẫu tương tự khi tiền huấn luyện).
   - Do đó, kết quả trên Benchmark 1 là **điểm chuẩn cơ bản cho lỗ hổng đơn file kinh điển**, và cần tiếp tục kiểm chứng trên các bộ dữ liệu đa file/logic DeFi phức tạp hơn (**Damn Vulnerable DeFi** và **bộ báo cáo audit công bố gần đây**) — nơi các lỗ hổng xuyên hợp đồng (cross-contract) và logic kinh tế sẽ là phép thử thực sự cho cả 2 nhóm baseline lẫn hệ thống đề xuất.

3. **Hàm ý trực tiếp cho kiến trúc hệ thống đề xuất của đồ án:**
   - Kết hợp **Static Analysis (Slither)** làm lớp tín hiệu nền siêu nhanh/miễn phí → **LLM Agent có cấu trúc** (tận dụng Recall cao của LLM nhưng giữ cơ chế lọc/quy trình chặt để tránh 88–145 FP như LLM chat thuần) → **Bước xác minh động / PoC (Foundry / Symbolic)** để loại bỏ False Positive và cung cấp bằng chứng khai thác thực tế.
