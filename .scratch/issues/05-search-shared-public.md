# 05 — SEARCH và LIST_SHARED/LIST_PUBLIC có paging theo ACL

Chủ trì: Hưng. Lịch: Ngày 5. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Thêm search.c/.h và ba nhánh dispatcher độc lập theo spec 4.5; SQL LIKE literal có bind/escape, cursor trên candidate đã xét. Response có owner/path/permissions, che ancestor private. LIST thêm permissions. Serialize response một lần, quá 16 KiB trả TOO_LARGE để retry limit nhỏ, không ngắt kết nối.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[01](01-baseline-fixtures.md) → 05.

## Test / kiểm chứng

TCP fixture nhiều owner/tên trùng, %/_/backslash/dấu nháy/Unicode, hơn 50 candidate, trang toàn mục deny; gom mọi trang không thiếu/trùng ID. Direct mount không lộ cha private, path quá dài và tên cần JSON escape. Quá frame limit rồi retry cùng cursor limit=1.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Ba lệnh yêu cầu login, validate query/limit/after_id và dùng bind SQL.
- [x] Candidate bị ACL từ chối không lộ tên/path; lỗi DB không bị skip như deny.
- [x] Cursor tăng theo ID cuối đã xét; trang rỗng vẫn có cursor nếu còn candidate, kết thúc null.
- [x] Items có đúng id/owner/logical_path/kind/permissions; không trả storage_key hoặc path đĩa.
- [x] My Files giữ LIST(root); Shared chỉ grant cho user khác owner, Public đúng visibility; root không xuất hiện search/views.
- [x] TOO_LARGE không làm mất session/cursor, không serialize nháp từng item; protocol ghi rõ semantics.
