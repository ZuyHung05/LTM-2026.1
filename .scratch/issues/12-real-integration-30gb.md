# 12 — Hỗ trợ nghiệm thu tích hợp thật và đo 30 GB

Chủ trì: Hưng. Lịch: Ngày 8. Trạng thái: BLOCKED — thiếu H-ACL/H-TRANSFER/H-FOLDER/H-WEB và disk 30 GB.

## Phạm vi

Hoàng chủ trì upload/download/folder/Web; Hưng kiểm API/core, đo concurrency/RAM/RTT và sửa P0 phía Hưng. Chuẩn bị script đo/report độc lập khi thiếu module. Bắt buộc cổng H-ACL, H-TRANSFER, H-FOLDER, H-WEB cho kết quả nhóm; không implement sản phẩm của Hoàng để vượt blocker.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[11](11-race-acl-audit.md) → 12.
Blocking edges ngoài: H-ACL → 12; H-TRANSFER → 12; H-FOLDER → 12; H-WEB → 12. Có thể chuẩn bị đo/report trước, chưa được đóng ticket nếu thiếu nghiệm thu thật.

## Test / kiểm chứng

Linux kiểm disk; >2 GiB rồi >=30 GB dữ liệu thật hai chiều, hash/size nguồn/server/tải về; peak RSS server+bridge, thời gian/throughput, LIST/SEARCH RTT đồng thời. Cây nhiều tầng/dir rỗng/2 worker/một file lỗi, 2 browser A/B, ngắt transfer/lỗi hash/thiếu disk và cleanup.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [ ] T05 có bằng chứng byte/hash hai chiều, thời gian/RSS/RTT và thông số máy; không sparse-only.
- [ ] T04/T06/T07/T13 chạy với module thật, batch lỗi không báo toàn bộ thành công.
- [x] Không đủ disk/môi trường/module ghi BLOCKED/NOT RUN kèm owner/điều kiện gỡ, không tick pass.
- [ ] P0 thuộc core được sửa và retest; lỗi Hoàng có tái hiện/contract để bàn giao.
- [x] Kết quả stub/harness tách khỏi integration thật, release gate còn chặn nếu chưa có bằng chứng.
