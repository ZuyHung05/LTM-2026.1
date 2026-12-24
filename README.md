# IT4062 — File Server nhóm 6

Hưng: nền mạng/resource/auth/CRUD. Hoàng: ACL/transfer/Web. Server C dùng TCP non-blocking, `select()`, TLP và SQLite. Core hiện có `PING`, auth/profile (`REGISTER`, `LOGIN` kèm giới hạn 5 lần sai/kết nối, `LOGOUT`, `GET_PROFILE`, `UPDATE_PROFILE`, `CHANGE_PASSWORD`), `LIST`/`CWD`, CRUD cây (tối đa 5000 node, 64 tầng), `COPY` file/thư mục, `SEARCH` (rút gọn đường dẫn dài `/...`), `LIST_SHARED`, `LIST_PUBLIC` và audit (lọc lệnh lạ thành `UNKNOWN_COMMAND`). ACL tối thiểu đã có; transfer hook vẫn nối qua stub tạm của Hoàng (`compat/hoang_transfer_stub.c`).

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

Xem 20 dòng nhật ký audit mới nhất khi demo:

```bash
sqlite3 file_server.db "SELECT a.created_at, u.username, a.action, a.resource_id, a.result FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 20;"
```

Mặc định Makefile link `server/compat/hoang_transfer_stub.c`: frame upload/download trả `INVALID_STATE`, không báo hoàn tất giả. Khi Hoàng bàn giao implementation thật cùng contract `transfer.h`, chọn rõ source khi build:

```bash
make -C server clean
make -C server TRANSFER_SOURCE=transfer/transfer.c
```

Chạy lại `make -C server test` với cùng `TRANSFER_SOURCE` để kiểm tích hợp; test C `test_day4` vẫn dùng stub riêng cho fixture. Các test hiện tại xác nhận core qua TCP/SQLite/blob thật, chưa xác nhận upload/download hoặc Web thật.

## Cấu trúc

- `server/`: server C, schema SQLite và các module nghiệp vụ.
- `tests/`: unit test, TCP integration test và phép thử COPY file lớn chạy thủ công.
- [docs/protocol.md](docs/protocol.md): contract TLP, lệnh, quyền và lỗi.
- [AGENTS.md](AGENTS.md) và [kế hoạch 10 ngày](IT4062_Nhom6_File_Server_Plan_10_ngay.md): quy tắc và phân công dự án.

`make -C server test` chạy được từ bản clone sạch. Phần transfer thật và TCP client/bridge của Hoàng chưa có trong repo.

## Tham khảo

Khung socket/select/client/queue tham khảo dự án học tập [MaiMinhQuan/IT4062-file-sharing](https://github.com/MaiMinhQuan/IT4062-file-sharing). Code TLP, SQLite/auth và dispatcher được viết cho nhóm 6 theo kế hoạch 10 ngày.
