# 01 — Chốt baseline và bộ fixture thay phụ thuộc Hoàng

Chủ trì: Hưng. Lịch: Ngày 5. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Đọc lại main tại SHA triển khai, đối chiếu spec với 010157f. Tách helper TLP đang có và fixture A/B/C, ACL, blob thật khỏi test nghiệp vụ; dùng DB/storage tạm. Đánh dấu implementation ACL tối thiểu hiện hữu và mọi fixture tạm bằng marker của spec. Chuẩn bị baseline Linux; không viết transfer/Web.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

Không có ticket nội bộ chặn.

## Test / kiểm chứng

Chạy test_frame, test_stream, test_schema và suite hiện hữu trên Linux với đủ dependency; tạo 0-byte/binary fixture, đối chiếu size/SHA-256. So sánh API header với baseline.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Ghi SHA/OS/toolchain và kết quả baseline thật, phân biệt PASS với BLOCKED.
- [x] Fixture A/B/C dùng hash hợp lệ, không đụng dữ liệu runtime của người dùng.
- [x] Mỗi phần tạm có chuỗi // TODO(Hoang): temporary stub và chỉ dẫn thay thế.
- [x] acl_can chạy luật quyền thật; không có allow-all stub.
- [x] Helper Python sendall/read_exact và fixture blob được test; không gọi đó là transfer thành công.
