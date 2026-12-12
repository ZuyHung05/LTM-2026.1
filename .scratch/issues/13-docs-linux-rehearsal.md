# 13 — README, protocol, sơ đồ và báo cáo Linux

Chủ trì: Hưng. Lịch: Ngày 9. Trạng thái: tài liệu và test Linux đã có; rehearsal/release gate còn chặn.

## Phạm vi

Cập nhật docs theo code cuối: LIST limit, DELETE không trash, recursive/paging/mount/permissions, hooks và giới hạn; giữ source tham khảo rõ. Viết build/run/test từ clone sạch, sơ đồ luồng TLP/ACL/copy và test report T01–T14. Chuẩn bị phần docs không phải chờ 12; đóng nghiệm thu đầy đủ cần kết quả 12.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[11](11-race-acl-audit.md) → 13.
Cổng đóng nghiệm thu đầy đủ: 12 → 13 (có thể viết docs/clean build trước); 12 chưa đạt thì report vẫn ghi thiếu và ticket chưa được đánh hoàn tất toàn bộ.

## Test / kiểm chứng

Clone sạch Linux/WSL không dựa docs local ignored, cài dependency README, make clean/test không warning; sanitizer case nhỏ nếu có. Rehearsal 2 người theo demo script Hoàng và đối chiếu report/actual code.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] README đủ build/run/test server và cách chọn stub/real, không path máy tác giả.
- [x] protocol phản ánh code cuối, response/error/state và thay đổi API được ghi; mô tả trash/user_version cũ được sửa.
- [x] Test report có SHA/OS/lệnh/log/status T01–T14, dẫn kết quả 12 hoặc ghi thiếu.
- [ ] Clean clone build/test Linux đạt; file cần phát hành thực sự tracked (docs đang ignore phải thêm có chủ đích).
- [ ] Sơ đồ và kịch bản vấn đáp giải thích được partial IO, quyền, transaction và copy chunk; rehearsal đầy đủ chỉ pass khi 12 đã đạt.
