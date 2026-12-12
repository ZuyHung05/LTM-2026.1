# 10 — T01–T03: multi-client, slow reader và malformed frames

Chủ trì: Hưng. Lịch: Ngày 7. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Mở rộng tests mạng đúng trọng tâm select/nonblocking. Đo độ trễ khi COPY và PBKDF2, sửa lỗi core tìm thấy; đóng feature freeze. Không thêm tính năng mới hoặc server thread pool.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[09](09-transfer-hooks.md) → 10.

## Test / kiểm chứng

Linux TCP 3–10 client, 30 slot/reuse; header từng byte/payload split, >16 coalesced frames và không gửi thêm; ép partial send/EAGAIN bằng socket buffer nhỏ và slow reader, EOF giữa frame, type/len sai, client gửi RESPONSE; session độc lập/logout/restart.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Không mất/trộn response hoặc bỏ quên frame trong recv_buf; buffer/queue bounded.
- [x] Slow reader không làm client khác mất LIST/LOGIN/PING; lưu RTT thực đo, không khẳng định độ trễ chưa đo.
- [ ] EOF/lỗi thật dọn slot/session/copy/transfer/locks; EINTR/EAGAIN không đóng nhầm hay spin.
- [x] Malformed header đóng đúng contract, lỗi nghiệp vụ giữ socket; SIGPIPE không giết server.
- [x] Suite Linux sạch và báo cáo feature freeze ghi lỗi còn mở, mock vs real rõ ràng.
