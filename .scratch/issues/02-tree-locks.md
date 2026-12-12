# 02 — Snapshot cây và bảo vệ lock/reservation theo subtree

Chủ trì: Hưng. Lịch: Ngày 5. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Thêm resources/tree.c/.h nhỏ: DFS snapshot cha trước con, max 1024 node/64 tầng; mảng entry có chỉ số cha. Bổ sung helper ancestor/subtree trong locks và dùng cho mutation/create/reserve; giữ header cũ, chỉ thêm API cần thiết. Đây là prerequisite để root read lock bảo vệ toàn COPY.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[01](01-baseline-fixtures.md) → 02.

## Test / kiểm chứng

C test cây nhiều tầng/rỗng, giới hạn và chu trình bị MOVE từ chối; root read lock + thử MKDIR/reserve/rename/move/delete con, lock WRITE con; nhiều reader cùng cây. Ép lỗi truy vấn ancestor, đầy bảng lock/reserve, release client.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Snapshot chứa đủ node, cha trước con; quá giới hạn TOO_LARGE trước mutation.
- [x] Read lock cây chặn sửa/thêm con và WRITE descendant, READ/READ vẫn được.
- [x] Lock con chặn mutation ancestor; reservation con bảo vệ cây đích.
- [x] Lỗi DB không bị coi là không bận; lấy lock/reserve lỗi giữa chừng thu hồi phần đã lấy.
- [x] Không cần 1 lock cho từng node; caller cũ còn build, contract bổ sung ghi protocol.
