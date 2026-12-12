# 14 — Regression, chốt tài liệu và đóng gói ngày 10

Chủ trì: Hưng. Lịch: Ngày 10. Trạng thái: TODO — chỉ lập ticket, chưa triển khai.

## Phạm vi

Chạy regression phiên bản cuối, đối chiếu 13 hàng tính năng và T01–T14, đóng gói source/docs/tests/bằng chứng. Chỉ fix hồi quy/P0; không thêm tính năng. Chuẩn bị tag release theo quy trình repo ở giai đoạn triển khai, không tạo tag/push trong tác vụ viết spec này.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[12](12-real-integration-30gb.md) → 14; [13](13-docs-linux-rehearsal.md) → 14.

## Test / kiểm chứng

Linux clean build + full suite; browser/folder/ACL với Hoàng; xác nhận kết quả 30 GB còn ứng với code cuối, nếu sửa transfer/integrity phải chạy lại case chịu ảnh hưởng. Mở gói ở thư mục sạch, làm theo README.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [ ] Không P0 đã biết còn mở, tất cả thay đổi cuối có retest tương ứng.
- [ ] Checksum/size và evidence transfer thật đủ, không dùng stub để đóng acceptance sản phẩm.
- [ ] Checklist req phân công rõ PASS/FAIL/NOT RUN, phần chưa đạt ghi trung thực và không tuyên bố release hoàn tất.
- [ ] Gói có source/header/schema/tests/docs, không chứa DB/storage/test 30 GB/password local.
- [ ] SHA release khớp report, lệnh build/test tái lập được; quyết định tag/release chỉ sau các blocking edges và gate đạt.
