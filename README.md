# IT4062 — File Server nhóm 6

Hưng: nền mạng/resource/auth/CRUD. Hoàng: ACL/transfer/Web. Server C dùng TCP non-blocking, `select()`, TLP và SQLite. Core hiện có PING, auth/profile, LIST/CWD, CRUD cây, COPY file/thư mục, SEARCH, LIST_SHARED, LIST_PUBLIC và audit. ACL tối thiểu đã có; transfer hook đã nối qua stub tạm của Hoàng.

## Build và chạy trên Ubuntu/WSL

```bash
sudo apt update
sudo apt install build-essential pkg-config libcjson-dev libsqlite3-dev libssl-dev python3
make -C server
./server/file_server 1234
```

Terminal khác chạy test (test tự mở server ở port tạm):

```bash
make -C server test
make -C server clean
```

Test thủ công COPY nội bộ với blob thật `2 GiB + 1 byte` (cần ít nhất khoảng 4.5 GiB trống cho nguồn và bản sao; chọn filesystem có đủ dung lượng, tránh `/tmp` dạng tmpfs):

```bash
make -C server
python3 tests/manual_copy_large.py --temp-dir /duong/dan/co-du-dung-luong
```

Script ghi byte thật, đối chiếu byte count/SHA-256 hai blob, dung lượng cấp phát, RSS của server và PING RTT khi COPY. Đây là phép thử COPY nội bộ, không phải T05 upload/download 30 GB.

CLI: `./server/file_server [port] [db_path] [schema_path]`. Mặc định port 1234, DB `file_server.db` trong thư mục làm việc, schema cạnh file thực thi (`server/database/schema.sql`). DB tạo lúc khởi động và giữ tài khoản qua restart. Server bind IPv4 INADDR_ANY, tối đa 30 TCP slots. SIGINT/SIGTERM dừng server và đóng socket; thao tác auth/resource ghi vào `audit_logs`.

Mặc định Makefile link `server/compat/hoang_transfer_stub.c`: frame upload/download trả `INVALID_STATE`, không báo hoàn tất giả. Khi Hoàng bàn giao implementation thật cùng contract `transfer.h`, chọn rõ source khi build:

```bash
make -C server clean
make -C server TRANSFER_SOURCE=transfer/transfer.c
```

Chạy lại `make -C server test` với cùng `TRANSFER_SOURCE` để kiểm tích hợp; test C `test_day4` vẫn dùng stub riêng cho fixture. Các test hiện tại xác nhận core qua TCP/SQLite/blob thật, chưa xác nhận upload/download hoặc Web thật. Xem [báo cáo Hưng ngày 5–10](REPORT_HUNG_DAYS5_10.md) để biết kết quả nghiệm thu và phần còn chặn.

## Nội dung

- [Quy tắc triển khai](AGENTS.md).

`tests/` có trong repo để `make -C server test` chạy từ bản clone sạch. `docs/protocol.md` ghi contract TLP; các ghi chú cá nhân khác trong `docs/` vẫn ở máy nhóm. Transfer thật và TCP client/bridge của Hoàng chưa có trên nhánh này.

## Kiểm chứng hiện tại

Trên macOS, `make -C server clean && make -C server test` đã pass với Homebrew `pkgconf`/`cjson`, gồm test C và TCP integration Python. Linux/WSL vẫn là môi trường nghiệm thu chính thức; xem báo cáo để biết lệnh và kết quả gần nhất. PBKDF2 chạy đồng bộ trong event loop nên cần đo độ trễ PING của client khác khi đăng ký/đăng nhập.

## Tham khảo

Khung socket/select/client/queue tham khảo dự án học tập [MaiMinhQuan/IT4062-file-sharing](https://github.com/MaiMinhQuan/IT4062-file-sharing), bản local ở thư mục ngang cấp `IT4062-file-sharing`. Code TLP, SQLite/auth và dispatcher được viết cho nhóm 6 theo kế hoạch 10 ngày. Chưa chuyển code group/MySQL/Base64 của repo cũ vào sản phẩm.
