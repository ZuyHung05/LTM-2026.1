# 11 — T08–T12: race, cycle, rollback và audit

Chủ trì: Hưng. Lịch: Ngày 8. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Hệ thống hóa regression nhiều socket trên cây/ACL/lock/reservation, cập nhật và sửa P0 thuộc Hưng. Tạm dùng lock harness cho transfer đang thiếu, phân biệt kết quả thật với giả lập.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[10](10-network-multiclient.md) → 11.

## Test / kiểm chứng

Hai socket cùng owner, B có quyền thích hợp; copy/download giữ read lock trong lúc rename/delete/move ancestor/con; reserve upload/copy trùng tên; revoke rồi thao tác mới; disconnect cho phép thao tác lại. SQL/file injection giữa cây và kiểm audit. Chạy lại phần ảnh hưởng sau fix.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Ma trận BUSY/CONFLICT/FORBIDDEN/root/cycle có assert và không làm hỏng nguồn.
- [x] Sau disconnect, không còn stale lock/reserve/cwd; kết quả copy độc lập hash/size đúng.
- [x] Preflight deny/SQL fail không để cây bị sửa một phần; unlink sau commit báo đúng giới hạn.
- [x] Audit cuối đầy đủ không duplicate/secret qua restart.
- [x] Có danh sách P0 và bằng chứng retest; phần transfer thật vẫn gated H-TRANSFER, không gộp harness thành pass thực tế.
