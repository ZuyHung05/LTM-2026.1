# IT4062 — File Server nhóm 6

File Server TCP viết bằng C trên Linux (non-blocking `select()`, giao thức nhị phân TLP 5-byte, SQLite, OpenSSL PBKDF2/SHA-256, cJSON), đi kèm client C dòng lệnh và cầu nối Web (Flask + HTML/CSS/JS).

## Tính năng đã có

- **Mạng & giao thức TLP:** TCP non-blocking + `select()`, tối đa 30 kết nối đồng thời, xử lý split/coalesce, partial send/recv, backpressure, dọn kết nối khi EOF/SIGINT/SIGTERM.
- **Tài khoản & phiên:** `REGISTER`, `LOGIN` (giới hạn 5 lần sai/kết nối), `LOGOUT`, `GET_PROFILE`, `UPDATE_PROFILE`, `CHANGE_PASSWORD`; băm mật khẩu PBKDF2-HMAC-SHA256 100.000 vòng + salt 16 byte.
- **Quản lý file & thư mục:** `LIST` (tối đa 20 mục/trang), `CWD`, `MKDIR`, `RENAME`, `DELETE` đệ quy, `MOVE` (chống chu trình), `COPY` file/thư mục bất đồng bộ theo khúc 64 KiB, `SEARCH` (rút gọn đường dẫn dài `/...`), `LIST_SHARED`, `LIST_PUBLIC`.
- **Phân quyền ACL:** `GET_ACL`, `SET_VISIBILITY` (`PRIVATE`/`SHARED`/`PUBLIC`), `GRANT`, `REVOKE` (hỗ trợ `recursive: true` trong một transaction), kiểm quyền `r/w/x` và duyệt cha.
- **Truyền file & thư mục:** `UPLOAD_BEGIN`/`DOWNLOAD_BEGIN`/`FILE_DATA`/`FILE_END`/`CANCEL` streaming 64 KiB kiểm SHA-256, khóa đọc `BUSY` chống xóa/sửa khi đang tải; `MANIFEST_PAGE`/`GET_MANIFEST` hỗ trợ cây thư mục và thư mục rỗng.
- **Audit log:** ghi nhật ký vào bảng `audit_logs` trong SQLite, lọc lệnh lạ thành `UNKNOWN_COMMAND`, không ghi mật khẩu/payload.
- **Client C & Giao diện Web:** CLI trong `client/client.c` và Web app trong `web/` (stream trực tiếp file lớn, upload/download thư mục qua File System Access API trên Chrome/Edge).

## Build và chạy trên Ubuntu/WSL

```bash
sudo apt update
sudo apt install build-essential pkg-config libcjson-dev libsqlite3-dev libssl-dev python3 python3-venv
make -C server && ./server/file_server 5500 metadata.db
```

Chạy client C dòng lệnh (hỗ trợ `PING`, `REGISTER`, `LOGIN`, `LOGOUT`, `GET_PROFILE`, `UPDATE_PROFILE <tên>`, `CHANGE_PASSWORD <cũ> <mới>`, `LIST`, `CWD`, `MKDIR`, `RENAME`, `MOVE`, `COPY`, `DELETE`, `SEARCH`, `LIST_SHARED`, `LIST_PUBLIC`, `GET_ACL`, `SET_VISIBILITY`, `GRANT`, `REVOKE`, `UPLOAD <path>`, `DOWNLOAD <id> <path>`, `QUIT`):

```bash
./server/client 127.0.0.1 5500
```

> Lưu ý: lệnh `GRANT` và `REVOKE` trên client C dòng lệnh chỉ áp dụng cho **một mục** (không đệ quy). Để áp dụng cho cả thư mục con, dùng giao diện Web hoặc gửi `recursive: true` qua TLP.

Chạy giao diện Web (trên trình duyệt Chrome/Edge mở `http://127.0.0.1:8080`):

```bash
python3 -m venv .venv
.venv/bin/pip install -r web/requirements.txt
.venv/bin/python web/app.py 127.0.0.1 5500 8080     # mở http://127.0.0.1:8080
```

Chạy toàn bộ bộ test C và Python (gồm cả test Web nếu dùng `.venv`):

```bash
PATH="$PWD/.venv/bin:$PATH" make -C server test
make -C server clean
```

Xem 20 dòng nhật ký audit mới nhất khi demo:

```bash
sqlite3 metadata.db "SELECT a.created_at, u.username, a.action, a.resource_id, a.result FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 20;"
```

Test thủ công COPY nội bộ với blob thật `2 GiB + 1 byte` (cần tối thiểu ~4.5 GiB trống, tránh `/tmp` dạng tmpfs):

```bash
make -C server
python3 tests/manual_copy_large.py --temp-dir /duong/dan/co-du-dung-luong
```

CLI server: `./server/file_server [port] [db_path] [schema_path]` (mặc định port `1234`, DB `file_server.db`, schema cạnh file thực thi `server/database/schema.sql`).

## Cấu trúc

- `server/`: server C (`main.c`, `io/`, `net/`, `protocol/`, `database/`, `auth/`, `resources/`, `permissions/`, `copy/`, `transfer/`).
- `client/`: client C dòng lệnh (`client/client.c`).
- `web/`: cầu nối HTTP–TCP Flask (`app.py`, `tcp_client.py`) và giao diện HTML/CSS/JS (`static/`).
- `tests/`: 7 bộ unit test C, tích hợp TCP/transfer/Web bằng Python và script đo COPY file lớn.
- [docs/protocol.md](docs/protocol.md): đặc tả giao thức TLP, lệnh, quyền và mã lỗi.
- [AGENTS.md](AGENTS.md): quy chuẩn code C và Doxygen tiếng Việt.

## Tham khảo

Khung socket/`select`/client/queue tham khảo dự án học tập [MaiMinhQuan/IT4062-file-sharing](https://github.com/MaiMinhQuan/IT4062-file-sharing). Giao thức TLP, SQLite, auth, ACL, transfer/manifest, client C và Web bridge được xây dựng cho nhóm 6.

## Đọc code từ đâu

Mỗi lệnh đi theo cùng một đường:

```
io_multiplexing.c        select() báo có dữ liệu, tách ra từng frame
  -> command.c           command_dispatch(): đọc JSON {cmd, args}, gọi handle_xxx()
       -> file nghiệp vụ  handle_xxx(): đọc tham số -> kiểm quyền -> SQL -> kết quả
  -> command.c           ghi audit, xếp RESPONSE vào send_buf
io_multiplexing.c        select() báo ghi được thì gửi đi
```

| Muốn hiểu | Mở file |
|---|---|
| Đăng ký, đăng nhập, mật khẩu | `server/auth/auth.c` (thuật toán băm ở `hash.c`) |
| Xem, tạo, đổi tên, chuyển, xóa file và thư mục | `server/resources/resource.c` |
| Tìm kiếm, mục được chia sẻ, mục công khai | `server/resources/search.c` |
| Phân quyền | `server/permissions/acl.c` |
| Sao chép | `server/copy/copy.c` |
| Tải lên, tải xuống một file | `server/transfer/transfer.c` |
| Tải lên, tải xuống cả thư mục | `server/transfer/manifest.c` |
| `select()`, non-blocking | `server/io/io_multiplexing.c`, `server/net/client.c` |
| Khung tin 5 byte header | `server/protocol/frame.c` |

Thứ tự nên đọc lần đầu: `net/client.h` (trạng thái một kết nối) → `io/io_multiplexing.c` → `protocol/command.c` → `handle_mkdir()` trong `resources/resource.c`. Các lệnh còn lại viết theo cùng khuôn đó.
