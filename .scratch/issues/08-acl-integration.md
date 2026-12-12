# 08 — Kiểm và sửa ACL nhất quán mọi CRUD/search

Chủ trì: Hưng. Lịch: Ngày 6. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Chạy ma trận quyền trên tất cả handler Hưng. Giữ direct shared/public mount được server xác minh, kiểm parent x trong mount; owner ở cây người khác không bypass. Rà quyền toàn cây, response permissions và path, thao tác sau revoke/visibility đổi. Thay ACL tối thiểu bằng bản Hoàng khi có, cùng chữ ký.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[06](06-db-file-errors.md) → 08; [07](07-audit-completion.md) → 08.
Cổng ngoài: H-ACL chặn nghiệm thu ACL thật, không chặn test fixture.

## Test / kiểm chứng

A owner, B shared r/rwx, C deny; private/public, root, x mất ở ancestor, direct share dưới private parent. So sánh direct ID/LIST/search/views/COPY/DELETE/MOVE/RENAME. Fixture SQL trước; chạy lại qua GRANT/REVOKE thật sau H-ACL.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Mọi handler có ma trận allow/deny và test phù hợp, không chỉ UI ẩn nút.
- [x] Subtree có một node deny thì mutation/copy không báo thành công một phần.
- [x] Direct share mount hợp lệ hoạt động nhưng không lộ ancestor private, quyền của owner trong cây người khác đúng.
- [x] Cùng hành động cho cùng user/resource nhất quán qua ID và các view.
- [x] Core fixture pass ghi riêng; nghiệm thu lệnh quản lý ACL thật BLOCKED tới H-ACL.
