# Dataset dự kiến chọn cho VeriAgent

## Baseline Benchmark

### SmartBugs Curated

#### Điểm mạnh
- Ground truth rõ ràng, dễ chấm tự động: Dữ liệu được gán nhãn chi tiết đến từng dòng lỗi trong file vulnerabilities.json kèm cấu trúc @vulnerable_at_lines. Bạn có thể dễ dàng viết script tự động tính Precision, Recall, F1-score cho VeriAgent.

- Tính đối chiếu học thuật cao: Đây là tập dữ liệu chuẩn từng được dùng để so sánh 9 công cụ phân tích tự động tại ICSE 2020 (với danh sách ICSE2020_curated_69.txt). Dùng tập này giúp bạn đặt kết quả của VeriAgent cạnh Slither, Mythril hay SmartCheck một cách thuyết phục.

- Bao phủ 9 nhóm lỗi kinh điển: Phân loại rõ ràng theo DASP taxonomy (Reentrancy, Access Control, Arithmetic, Unchecked Low Level Calls, DoS, Bad Randomness, Front Running, Time Manipulation, Short Addresses).

#### Hạn chế
S- olidity quá cũ (0.4.x): Phần lớn hợp đồng viết bằng phiên bản cũ (như ^0.4.25). Các lỗi như Arithmetic (Overflow/Underflow) đã được Solidity >=0.8.0 tự động chặn, còn Short Addresses gần như không còn xuất hiện trong thực tế. Ngoài ra, phiên bản cũ cũng có thể gây khó khăn khi chạy kèm Foundry nếu không cấu hình compiler phù hợp.

- Code ngắn, đơn file (Single-file): Các mẫu trong tập này không có kiến trúc multi-contract, proxy nâng cấp hay logic DeFi phức tạp. Chúng không khai thác hết thế mạnh của vòng lặp ReAct hay AST repo map.

- Rủi ro Data Contamination (Học thuộc): Vì repo công khai nhiều năm, các LLM nền tảng gần như đã thấy các đoạn code này trong dữ liệu huấn luyện. Đặc biệt, trong file gốc có sẵn comment đáp án (// <yes> <report> CATEGORY).

- Khó đo False Positive Rate (FPR) toàn diện: Tập này chủ yếu chứa các contract có lỗi, thiếu các contract hoàn toàn sạch (benign) để kiểm chứng xem VeriAgent có hay báo lỗi ảo hay không.

#### Khuyến nghị
- Bắt buộc tiền xử lý (Sanitize) trước khi chạy: Viết script xóa sạch toàn bộ comment (@source, @vulnerable_at_lines, // <yes> <report>...) và ẩn tên thư mục/tên file (vì tên file như timed_crowdsale.sol đã gợi ý sẵn lỗ hổng cho LLM).

- Dùng cho Baseline: Dùng để đo khả năng phát hiện lỗi cú pháp/kinh điển và chứng minh VeriAgent lọc false positive tốt hơn chạy Slither độc lập.