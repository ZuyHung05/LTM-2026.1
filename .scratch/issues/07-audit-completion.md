# 07 — Hoàn thiện audit cho auth, CRUD, search và job

Chủ trì: Hưng. Lịch: Ngày 5–6. Trạng thái: core đã triển khai; xem từng AC và cổng tích hợp còn chặn.

## Phạm vi

Sửa mapping REGISTER actor/root; log mọi lệnh trừ PING, invalid request không lưu payload, log copy hoàn tất/disconnect một lần. Bổ sung chỗ báo stderr khi audit thất bại và quy ước hook cho Hoàng gọi kết quả transfer/ACL. Không whitelist, không log từng data chunk.

Thiết kế áp dụng: [HUNG_DAYS5_10_SPEC.md](../HUNG_DAYS5_10_SPEC.md), AGENTS.md và đúng ngày trong kế hoạch gốc. Giữ code C đơn giản, comment tiếng Việt; ngoài phạm vi không tự mở rộng.

## Phụ thuộc (blocking edges)

[03](03-recursive-delete-move.md) → 07; [04](04-recursive-copy.md) → 07; [05](05-search-shared-public.md) → 07.

## Test / kiểm chứng

Kiểm SQLite audit sau login đúng/sai, register, logout, profile, CWD/LIST, CRUD/search/views, copy success/fail/disconnect và JSON hỏng; restart giữ log. Ép insert audit lỗi; tìm password/token/raw bytes trong stderr/DB.

Với thay đổi C: build `-std=c11 -Wall -Wextra` sạch, chạy test liên quan và suite tại cổng tích hợp trên Linux/WSL; ghi SHA, lệnh, kết quả và log. Mac chỉ là kiểm nhanh. Thiếu điều kiện ghi BLOCKED/NOT RUN, không tick checkbox.

## Acceptance Criteria

- [ ] Mỗi action đã kết thúc có time/actor/resource/result đúng, PING không ghi.
- [x] REGISTER user và root không bị nhầm ID; logout giữ actor trước reset.
- [x] Copy dài chỉ ghi kết quả cuối hoặc disconnect, không trùng và không ghi success sớm.
- [x] Invalid/unknown request log metadata an toàn; không password/hash/salt/token/payload.
- [x] Audit fail có chẩn đoán stderr, không đảo kết quả nghiệp vụ đã commit; hook bàn giao có ví dụ.
