# 06 — Sửa lỗi bắt buộc DB/file còn lại sau ngày 1–4

Chủ trì: Hưng. Lịch: Ngày 6. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Kiểm BEGIN/COMMIT/ROLLBACK của REGISTER và CRUD, PRAGMA/kiểm users khi mở DB; phân biệt SQLITE_ROW/DONE/lỗi trong resource/ACL/reservation. Check fread/fwrite/ferror/fclose/rename/unlink, cleanup đang dùng. Xử lý tên control như protocol, kiểm listener fcntl/FD_SETSIZE và lỗi loop. Không schema version, trash hoặc refactor kiến trúc.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[03](03-recursive-delete-move.md) → 06; [04](04-recursive-copy.md) → 06; [05](05-search-shared-public.md) → 06.

## Test / kiểm chứng

SQL trigger ép lỗi root insert REGISTER, DB locked/commit fail trong harness; reopen DB giữ dữ liệu/foreign_keys. File thiếu/sai hash/lỗi ghi/close/rename/unlink ở storage tạm, assert code không báo OK nhầm và server khác còn chạy. Chạy tests hiện hữu + 03–05.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] REGISTER atomic user/root cả khi lỗi, BEGIN/COMMIT failure không trả profile thành công.
- [x] DB init giữ nguyên dữ liệu cũ, bật foreign_keys có kiểm lỗi; vẫn chỉ kiểm bảng users.
- [x] Query fail không thành CONFLICT/empty/permission granted một cách sai lệch.
- [x] COPY không publish blob thiếu/hỏng do lỗi close/read/write; DELETE giữ chính sách sau commit của spec.
- [x] Socket khởi động lỗi nonblocking/FD vượt giới hạn bị từ chối rõ; không biến server thành blocking.
- [x] Build Linux C11/Wall/Wextra sạch, không thêm cơ chế ngoài AGENTS.
