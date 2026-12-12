# 09 — Nối hooks core với stub transfer có thể thay riêng

Chủ trì: Hưng. Lịch: Ngày 6. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Thêm compat/hoang_transfer_stub.c với ba hàm transfer.h, marker TODO; Makefile chọn explicit stub hoặc source thật, chỉ một implementation. Nối routing frame/writable/cleanup, giữ backpressure và COPY/session. Stub trả INVALID_STATE, writable/cleanup không giả state thành công. Tái dùng helper TCP test thay bridge. Khi Hoàng bàn giao, chọn real và chạy lại.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[08](08-acl-integration.md) → 09.
Cổng ngoài: H-TRANSFER/H-ACL chặn nghiệm thu real; H-FOLDER/H-WEB chặn smoke folder/browser. Stub cho phép hoàn thiện phần core trước.

## Test / kiểm chứng

Stub build và idle DATA/END/BEGIN trả lỗi rõ; EOF/logout reset không leak lock/session; coalesced frames không use-after-memmove. Link real sau H-TRANSFER: upload/download nhỏ, slow reader, END flush giữ read lock, logout/disconnect dọn state. H-WEB/H-FOLDER chạy smoke contract khi có.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [x] Header transfer.h giữ chữ ký; routing chỉ một nơi, stub tách khỏi nghiệp vụ và có đúng marker.
- [x] Build chọn stub/real rõ ràng, không duplicate symbol, không weak fallback im lặng.
- [x] Stub không trả READY/DONE hoặc tạo dữ liệu giả; báo cáo core chạy stub.
- [x] Frame được dùng trước memmove; read/write set theo capacity, không spin vì stub writable.
- [x] Cleanup trước reset slot, lock giải phóng đúng chủ; không xen COPY và transfer cùng socket.
- [x] Cổng real integration chỉ PASS sau H-TRANSFER, H-ACL; browser/folder smoke sau H-WEB/H-FOLDER.
