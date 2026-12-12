# 04 — COPY thư mục theo job 64 KiB và publish cây hoàn chỉnh

Chủ trì: Hưng. Lịch: Ngày 5. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Mở rộng CopyJob/start/step/cleanup dùng snapshot. Read lock nguồn, reserve tên đích, một file mở mỗi lần. Tạo blob/key độc lập, kiểm size/hash và file errors; chưa tạo metadata đến khi xong tất cả blob. Transaction ngắn publish cha trước con, rollback + cleanup khi lỗi. Giữ một RESPONSE cuối và scheduling select.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[02](02-tree-locks.md) → 04.

## Test / kiểm chứng

C/TCP copy cây rỗng/3 tầng/0-byte/binary/Unicode; đối chiếu manifest, hash, key khác; xóa bản copy nguồn còn nguyên. Socket B PING/LIST khi A copy; thử thêm/sửa node nguồn và đích. Ép hash/size/fwrite/fclose/rename/SQL commit lỗi; EOF ở giữa file và giữa các file.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] FILE cũ vẫn chạy; DIR hỗ trợ đủ con và thư mục rỗng, không skip node deny.
- [x] COPY DIR vào self/descendant bị chặn, trùng tên CONFLICT, quyền sai FORBIDDEN.
- [x] Mỗi lượt tối đa 64 KiB; RAM không tăng theo kích thước file.
- [x] Không thấy cây đích dở qua LIST/SEARCH; sau thành công owner mới PRIVATE, không sao ACL.
- [x] Trước commit lỗi/EOF dọn tất cả temp/blob mới và lock/reserve; nguồn nguyên vẹn.
- [x] Sau commit lỗi gửi response không xóa bản copy; một response/audit cuối, không transaction xuyên lượt select.
