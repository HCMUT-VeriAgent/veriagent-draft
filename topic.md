# Nghiên cứu và Xây dựng Trợ lý Kiểm toán Bảo mật Hợp đồng Thông minh theo Mô hình Tác nhân AI — VeriAgent

## Chi tiết đề tài
Mô tả

Đặt vấn đề & Động lực nghiên cứu (Motivation). Sự bùng nổ của mô hình ngôn ngữ lớn (LLM) đồng thời với sự trưởng thành của các trợ lý lập trình dạng tác nhân (agentic coding assistant) như Claude Code hay Codex đã kiểm chứng một mô hình kiến trúc hiệu quả: một LLM trung tâm vận hành trong vòng lặp tác nhân (plan – act – observe – reflect), được trang bị bộ công cụ (tool) triệu tập được và system prompt mã hoá phương pháp làm việc của chuyên gia. Đề tài chuyển giao đúng mô hình kiến trúc đó vào bài toán kiểm toán bảo mật hợp đồng thông minh (smart contract audit) — nơi một lỗ hổng có thể dẫn đến thiệt hại tài sản hàng triệu USD, trong khi auditor chuyên gia vẫn dành phần lớn thời gian cho trinh sát cấu trúc và rà lỗi cơ bản; các công cụ quét truyền thống chỉ phủ được lỗ hổng theo mẫu quen thuộc, còn các thử nghiệm LLM hiện có phần lớn dừng ở mức "hỏi–đáp" (chat-only): đọc code rồi phán đoán, thiếu cơ chế kiểm chứng độc lập nên kết quả không có bằng chứng, dễ sai lệch (hallucination) và bỏ sót. Điểm khác biệt của đề tài: không xây một chatbot trả lời câu hỏi audit, mà xây một trợ lý kiểm toán dạng tác nhân (agentic audit assistant) theo kiểu Claude Code/Codex — auditor giao việc như giao cho một junior auditor, agent tự trinh sát, tự gọi công cụ, tự kiểm chứng và báo cáo kèm bằng chứng.

## Mục tiêu & Kiến trúc. Hệ thống gồm 4 thành phần:

(1) Agent Core: LLM trung tâm vận hành vòng lặp plan – act – observe – reflect với hai chế độ: tương tác (REPL, auditor ra lệnh từng bước, agent đề xuất và thực thi) và tự trị (nhận đề mục, tự chạy trọn quy trình rồi tổng hợp); xử lý codebase lớn bằng chiến lược quản lý ngữ cảnh: chỉ mục, nén, bộ nhớ phát hiện tích luỹ (incremental findings memory) giữa các phiên;
(2) Bộ công cụ kiểm toán (Audit Toolset): đăng ký qua registry thống nhất và giao tiếp theo chuẩn mở MCP (Model Context Protocol) để mở rộng mà không phải sửa lõi: đọc/khám phá source, chỉ mục AST, biểu đồ thừa kế và luồng gọi hàm, engine quét tĩnh theo rule (tích hợp được công cụ mở như Slither, Echidna, hoặc engine nội bộ của nhóm nghiên cứu), sinh và chạy PoC/test (Foundry), truy vấn on-chain — nguyên tắc cốt lõi: mọi kết luận phải đi qua công cụ, không kết luận chỉ từ "trí nhớ" của mô hình;
(3) System Prompt & Phương pháp luận kiểm toán: hệ thống prompt nhiều tầng mã hoá quy trình audit chuyên nghiệp (scoping → recon → hypothesis-driven → verify → report), checklist lỗ hổng chuẩn ngành (DASP10, OWASP Smart Contract Top 10, SWC Registry), nguyên tắc evidence-first (mỗi phát hiện bắt buộc kèm bằng chứng tái lập được: PoC chạy được, trace, hoặc rule khớp), phân loại mức nghiêm trọng và tự triage false positive trước khi báo cáo;
(4) Đánh giá thực nghiệm: benchmark trên các dataset lỗi công khai (SmartBugs, Damn Vulnerable DeFi, bộ báo cáo audit đã công bố), đo precision/recall và chi phí so với hai baseline: LLM chat thuần và chạy công cụ thủ công; demo end-to-end trên dự án mẫu.
Thách thức & Đóng góp. Cửa sổ ngữ cảnh giới hạn trước codebase lớn; vòng lặp tác nhân tốn chi phí (token, độ trễ) và không tất định (non-deterministic); thiếu bộ dữ liệu chuẩn có ground-truth. Đóng góp:

(i) thiết kế và hiện thực hoá kiến trúc "một LLM trung tâm + bộ tool kiểm toán + system prompt phương pháp luận" cho lĩnh vực audit — mô hình đã được kiểm chứng ở trợ lý lập trình nhưng chưa được hệ thống hoá cho kiểm toán bảo mật;
(ii) bộ benchmark đo lường hiệu quả agentic audit so với LLM chat và quy trình thủ công;
(iii) bộ system prompt và thiết kế tool registry (chuẩn MCP) có thể tái sử dụng cho các lĩnh vực phân tích bảo mật khác.

## Nhiệm vụ đồ án.

1. Khảo sát kiến trúc của các trợ lý lập trình dạng tác nhân (Claude Code, Codex) và các nghiên cứu ứng dụng LLM trong kiểm toán hợp đồng thông minh; tổng hợp phương pháp luận kiểm toán chuyên nghiệp (scoping → recon → hypothesis-driven → verify → report) và checklist lỗ hổng chuẩn ngành (DASP10, OWASP Smart Contract Top 10, SWC Registry).

2. Thiết kế và cài đặt Agent Core: LLM trung tâm vận hành vòng lặp plan – act – observe – reflect với hai chế độ tương tác (REPL) và tự trị; chiến lược quản lý ngữ cảnh cho codebase lớn (chỉ mục, nén, bộ nhớ phát hiện tích luỹ giữa các phiên).

3. Xây dựng bộ công cụ kiểm toán giao tiếp theo chuẩn MCP: đọc/khám phá source, chỉ mục AST, biểu đồ thừa kế và luồng gọi hàm, quét tĩnh theo rule (tích hợp Slither/Echidna hoặc engine của nhóm), sinh và chạy PoC/test (Foundry), truy vấn on-chain.

4. Thiết kế hệ system prompt nhiều tầng mã hoá phương pháp luận kiểm toán: quy trình, checklist, nguyên tắc evidence-first, phân loại mức nghiêm trọng, tự triage false positive.

5. Đánh giá thực nghiệm trên các dataset lỗi công khai (SmartBugs, Damn Vulnerable DeFi, bộ báo cáo audit đã công bố), đo precision/recall và chi phí so với hai baseline (LLM chat thuần, chạy công cụ thủ công); demo end-to-end trên dự án mẫu; viết báo cáo đồ án chuyên ngành.

Sản phẩm bàn giao: công cụ CLI khả thi (Go/Python), bộ tool plugin mẫu + system prompt, benchmark cùng số liệu thực nghiệm, báo cáo đồ án chuyên ngành.

## Tài liệu tham khảo

1. OWASP — Smart Contract Security Top 10: https://owasp.org/www-project-smart-contract-top-10/

2. DASP — Decentralized Application Security Project Top 10: https://dasp.co/

3. SWC Registry — Smart Contract Weakness Classification: https://swcregistry.io/

4. Trail of Bits — Slither, Solidity static analysis framework: https://github.com/crytic/slither

5. Trail of Bits — Echidna, Ethereum smart contract fuzzer: https://github.com/crytic/echidna

6. Foundry — development toolkit cho Ethereum: https://getfoundry.sh/

7. Damn Vulnerable DeFi — bộ challenge kiểm toán bảo mật: https://damnvulnerabledefi.xyz/

8. SmartBugs — framework thực nghiệm phân tích smart contract: https://github.com/smartbugs/smartbugs

9. Model Context Protocol — đặc tả chuẩn tool cho LLM: https://modelcontextprotocol.io/