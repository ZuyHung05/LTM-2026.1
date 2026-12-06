# IT4062 — File Server nhóm 6

Hưng: nền mạng/resource/auth/CRUD. Hoàng: ACL/transfer/Web. Server C dùng TCP non-blocking, `select()`, TLP và SQLite. Đã có PING, REGISTER, LOGIN, LOGOUT, GET_PROFILE, UPDATE_PROFILE, LIST, CWD, MKDIR, RENAME, DELETE, MOVE, COPY file và audit. Storage/locks/reservation và ACL tối thiểu đã có source; upload/download chưa nối vào dispatcher.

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

CLI: `./server/file_server [port] [db_path] [schema_path]`. Mặc định port 1234, DB `file_server.db` trong thư mục làm việc, schema cạnh file thực thi (`server/database/schema.sql`). DB tạo lúc khởi động và giữ tài khoản qua restart. Server bind IPv4 INADDR_ANY, tối đa 30 TCP slots. SIGINT/SIGTERM dừng server và đóng socket; thao tác auth/resource ghi vào `audit_logs`.

## Nội dung

- [Quy tắc triển khai](AGENTS.md).

`tests/` có trong repo để `make -C server test` chạy từ bản clone sạch. `docs/protocol.md` ghi contract TLP; các ghi chú cá nhân khác trong `docs/` vẫn ở máy nhóm. Resource/storage/locks và ACL tối thiểu đã được link vào server; transfer và TCP client/bridge của Hoàng chưa tích hợp.

## Kiểm chứng hiện tại

Đã chạy trên macOS: C test frame/stream, resource ngày 3, storage và DELETE/MOVE/COPY ngày 4 pass; Python test schema pass. Toàn bộ source C đã qua kiểm tra cú pháp với header cJSON tạm. Mac hiện thiếu pkg-config/cJSON nên chưa build toàn server hoặc chạy integration TCP. Cần chạy `make -C server test` trên Linux/WSL trước khi nghiệm thu. PBKDF2 chạy đồng bộ trong event loop nên cần đo độ trễ PING của client khác khi đăng ký/đăng nhập.

## Tham khảo

Khung socket/select/client/queue tham khảo dự án học tập [MaiMinhQuan/IT4062-file-sharing](https://github.com/MaiMinhQuan/IT4062-file-sharing), bản local ở thư mục ngang cấp `IT4062-file-sharing`. Code TLP, SQLite/auth và dispatcher được viết cho nhóm 6 theo kế hoạch 10 ngày. Chưa chuyển code group/MySQL/Base64 của repo cũ vào sản phẩm.
