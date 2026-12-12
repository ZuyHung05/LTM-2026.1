# 03 — DELETE toàn cây và hoàn thiện RENAME/MOVE thư mục

Chủ trì: Hưng. Lịch: Ngày 5. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Áp preflight ACL/owner/busy toàn cây. DELETE metadata con trước cha trong transaction, commit rồi unlink trực tiếp; reset cwd mọi phiên thuộc cây. MOVE/RENAME giữ metadata-only và kiểm quyền/cycle/root/đích, không copy lại blob. Không thêm trash hoặc cleanup_pending.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[02](02-tree-locks.md) → 03.

## Test / kiểm chứng

C/TCP: cây 3 tầng, dir rỗng/file, 2 cwd ở các descendant; mixed owner/deny sâu; root, self/descendant, duplicate, BUSY. SQL trigger abort DELETE ở giữa cây: metadata và blob nguyên vẹn. Ép unlink lỗi sau commit: phản hồi/audit đúng thực trạng.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] DELETE thành công xóa hết cây/blob/ACL liên quan, cwd các phiên về root riêng.
- [x] Một node không đủ quyền/bị khóa làm toàn preflight thất bại, chưa xóa gì.
- [x] Lỗi SQL/COMMIT rollback metadata, không unlink trước commit.
- [x] Sau commit unlink lỗi báo IO_ERROR có message metadata đã xóa; vẫn dọn các blob còn lại và reset cwd.
- [x] MOVE/RENAME chặn root/cycle/trùng/busy, giữ ID và storage_key; cập nhật protocol/tests ngày 4 vốn mong dir có con trả CONFLICT.
