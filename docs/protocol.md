# TLP v1 — Giao thức File Server (Nhóm 6)

Header 5 byte: `Type` (`uint8_t`) + `Length` (`uint32_t` big-endian), tiếp theo là đúng `Length` byte payload (`Length` không tính header). Không dùng C struct làm wire header.

- `Type = 1` (`REQUEST`): JSON UTF-8 tối đa `16384` byte (`CONTROL_MAX`).
- `Type = 2` (`RESPONSE`): JSON UTF-8 tối đa `16384` byte.
- `Type = 3` (`FILE_DATA`): dữ liệu nhị phân nguyên gốc tối đa `65536` byte (`DATA_MAX`), an toàn với `NUL`/`CRLF`.
- `Type = 4` (`FILE_END`): JSON UTF-8 `{size, sha256}` tối đa `16384` byte.

Buffer nhận/gửi `131072` byte/client (`MAX_CLIENTS = 30`). Một control request outstanding mỗi socket; phản hồi đúng thứ tự. Parser giữ phần dư (`memmove`), hỗ trợ TCP split/coalesce. Payload mượn buffer nhận đến khi dispatch kết thúc. Kích thước và bộ đếm dùng `uint64_t`, số JSON nguyên trong giới hạn chính xác JS (`0 .. 2^53 - 1`).

JSON/request sai hoặc lệnh chưa hỗ trợ trả RESPONSE `ok:false, code:"BAD_REQUEST"`. `FILE_DATA`/`FILE_END` khi không có upload trả `INVALID_STATE`. Các lỗi nghiệp vụ giữ nguyên kết nối. `Type`/`Length` sai hoặc client gửi `RESPONSE` đóng socket. EOF giữa frame dọn kết nối, khóa và tệp tạm.

## Danh sách lệnh (đã triển khai đầy đủ)

Mọi lệnh ngoài `PING`, `REGISTER`, `LOGIN` yêu cầu phiên đã đăng nhập (`UNAUTHENTICATED` nếu chưa). Request dạng `{"cmd":"...","args":{...}}`; thành công trả `{"ok":true,"code":"OK","data":{...}}`, lỗi trả `{"ok":false,"code":"...","message":"..."}`.

| Lệnh | `args` | Kết quả `data` |
|---|---|---|
| `PING` | `{}` | `{message:"PONG"}` |
| `REGISTER` | `username, password` | `{id, root_id, username, display_name}` (chưa tự login) |
| `LOGIN` | `username, password` | `{id, root_id, username, display_name}` (gắn phiên vào socket) |
| `LOGOUT` | `{}` | `{}` (hủy transfer/khóa, xóa phiên, giữ socket) |
| `GET_PROFILE` | `{}` | `{id, root_id, username, display_name}` |
| `UPDATE_PROFILE` | `display_name` | `{id, root_id, username, display_name}` |
| `CHANGE_PASSWORD` | `old_password, new_password` | `{}` (giữ nguyên các phiên khác đang đăng nhập) |
| `LIST` | `parent_id?, limit?, after_id?` | `{items, next_after_id}` (`limit` mặc định và tối đa `20`) |
| `CWD` | `id` | `{cwd_id}` |
| `MKDIR` | `parent_id?, name` | `{id}` |
| `RENAME` | `id, name` | `{id, name}` |
| `DELETE` | `id` | `{id}` |
| `MOVE` | `id, dest_parent_id` | `{id, parent_id}` |
| `COPY` | `id, dest_parent_id` | `{id}` (chạy theo khúc 64 KiB, trả 1 RESPONSE cuối) |
| `SEARCH` | `query, limit?, after_id?` | `{items, next_after_id}` (`limit` mặc định `20`, tối đa `50`) |
| `LIST_SHARED` | `limit?, after_id?` | `{items, next_after_id}` |
| `LIST_PUBLIC` | `limit?, after_id?` | `{items, next_after_id}` |
| `GET_ACL` | `id` | `{id, visibility, entries:[{username, permissions}]}` |
| `SET_VISIBILITY` | `id, visibility, recursive?` | `{id}` |
| `GRANT` | `id, username, permissions, recursive?` | `{id}` |
| `REVOKE` | `id, username, recursive?` | `{id}` |
| `UPLOAD_BEGIN` | `parent_id?, name, size` | `{state:"READY"}` |
| `DOWNLOAD_BEGIN` | `id` | `{state:"READY", name, size, sha256}` |
| `CANCEL` | `{}` | `{}` (hủy lượt truyền đang chạy, giữ socket) |
| `MANIFEST_PAGE` | `parent_id, entries:[{path, kind}]` | `{folder_ids:[...]}` |
| `GET_MANIFEST` | `id, cursor?` | `{entries:[{id, path, kind, size}], total, next_cursor}` |

Mã lỗi chung: `BAD_REQUEST`, `UNAUTHENTICATED`, `FORBIDDEN`, `NOT_FOUND`, `CONFLICT`, `BUSY`, `INVALID_STATE`, `TOO_LARGE`, `IO_ERROR`, `INTEGRITY_ERROR`, `INTERNAL_ERROR`.

## Tài khoản và phiên

- `username`: 3–32 ký tự ASCII chữ/số/gạch dưới (**phân biệt hoa/thường**); trùng khi `REGISTER` trả `CONFLICT`.
- `password`: 8–128 byte; băm bằng PBKDF2-HMAC-SHA256 `100000` vòng với salt ngẫu nhiên 16 byte, digest 32 byte. Không bao giờ trả salt/hash trong JSON.
- `display_name`: tối đa 100 byte UTF-8, được phép rỗng.
- `REGISTER` tạo user và thư mục gốc `root` (`PRIVATE`) trong cùng một transaction SQLite.
- `REGISTER`/`LOGIN` khi socket đang đăng nhập trả `INVALID_STATE`. Mỗi kết nối TCP tối đa `5` lần `LOGIN` sai liên tiếp; từ lần thứ 6 trở đi trả `FORBIDDEN` ngay không chạy PBKDF2 (kết nối lại socket mới được thử tiếp; đăng nhập đúng đặt bộ đếm về 0).
- `CHANGE_PASSWORD` kiểm tra mật khẩu cũ (sai trả `FORBIDDEN`), lưu salt/hash mới và giữ nguyên các phiên khác đang đăng nhập. Một tài khoản có thể đăng nhập trên nhiều socket độc lập.

## Tài nguyên, tìm kiếm và thao tác cây

- Tên hợp lệ dài 1–255 byte, không nhận `.`, `..`, `/`, `\`, hay ký tự điều khiển. Trùng tên trả `CONFLICT`, tài nguyên đang bị khóa/đặt chỗ trả `BUSY`.
- `LIST`: `parent_id` bỏ qua nghĩa là `cwd_id`; `limit` mặc định và tối đa `20`; trả `items` gồm `id, parent_id, owner_id, name, kind, visibility, size, permissions` và `next_after_id` (`null` khi hết).
- `SEARCH` / `LIST_SHARED` / `LIST_PUBLIC`: tìm substring literal bằng SQLite `LIKE ... ESCAPE '\\'` (**chỉ bỏ qua hoa/thường với ký tự ASCII không dấu**); `limit` mặc định `20`, tối đa `50`. Mỗi mục trả thêm `owner` và `logical_path`; direct mount của người khác có `parent_id = 0` để không lộ cha `PRIVATE`. Khi `logical_path` vượt 1024 byte, server giữ phần đuôi và rút gọn các cha phía trên bằng tiền tố `/...`. Cursor là ID ứng viên cuối **đã xét** (kể cả mục bị ACL lọc); nếu JSON vượt 16 KiB trả `TOO_LARGE` để client giảm `limit`.
- `RENAME` và `MOVE`: yêu cầu chủ sở hữu, `w+x` ở cha (và cha đích với `MOVE`), không áp dụng giới hạn 5000 node, cấm sửa `root`, `MOVE` cấm tạo chu trình (vào chính mình hoặc con cháu → `BAD_REQUEST`). Chỉ sửa metadata SQLite, giữ nguyên blob và ID.
- `DELETE`: yêu cầu chủ sở hữu và `w+x` ở cha cho **mọi mục trong cây** (chủ thư mục không xóa được nếu bên trong có mục của người khác → `FORBIDDEN`), cấm xóa `root`, chặn nếu cây `BUSY`. Xóa metadata con trước cha trong một transaction rồi `unlink()` blob; nếu `unlink` lỗi sau `COMMIT`, server in cảnh báo stderr và vẫn trả `OK`. Mọi phiên đang đứng trong cây bị xóa được đưa về `root_id` riêng.
- `COPY`: nhận FILE hoặc DIR (cả cây, gồm thư mục rỗng), cấm sao chép vào chính mình hoặc con cháu (`BAD_REQUEST`). Giữ `LOCK_READ` trên nguồn và đặt chỗ đích, copy từng khúc 64 KiB mỗi lượt `select()`. Mỗi FILE tạo blob/key độc lập và **chỉ kiểm tra số byte** (SHA-256 giữ từ metadata nguồn). Chỉ sau khi mọi blob xong mới publish metadata (`PRIVATE`, chủ là người copy) trong một transaction và trả một RESPONSE `{id}`. Bỏ kết nối giữa chừng dọn job, tệp tạm, khóa và blob chưa publish.
- Giới hạn snapshot cây (`DELETE`, `COPY`, `GET_MANIFEST`, ACL `recursive`): tối đa `5000` node và `64` tầng; vượt quá trả `TOO_LARGE`.

## Quy tắc quyền (ACL)

- Bitmask `r = 4`, `w = 2`, `x = 1`. Ba chế độ `PRIVATE`, `SHARED`, `PUBLIC`.
- `LIST` cần `r+x`, `CWD` cần `x`, `MKDIR`/`UPLOAD` cần `w+x` trên cha, `DOWNLOAD`/`COPY` nguồn cần `r` (và `r+x` trên thư mục nguồn), `RENAME`/`MOVE`/`DELETE`/`SHARE` chỉ chủ sở hữu. Truy cập tài nguyên nằm trong cây khác phải có `x` qua các cha tới điểm mount `SHARED`/`PUBLIC` trực tiếp.
- Chỉ chủ tài nguyên gọi được `GET_ACL`, `SET_VISIBILITY`, `GRANT`, `REVOKE`. Thư mục `root` luôn trả `FORBIDDEN`.
- `GRANT` ghi đè quyền cũ và tự chuyển mục sang `SHARED`. Chuyển sang `PRIVATE` thì xóa hết dòng ACL của mục đó. `REVOKE` người chưa được cấp vẫn trả `OK`.
- Quyền không tự kế thừa. Tham số `recursive: true` áp dụng cho mọi mục trong cây mà người gọi là chủ sở hữu trong một transaction (mục của người khác trong cây được bỏ qua).

## Quy tắc truyền file và thư mục

- **Upload 1 file:** `UPLOAD_BEGIN {parent_id?, name, size}` → `READY` → các frame `FILE_DATA` → `FILE_END {size, sha256}` → RESPONSE `{id}`. Server kiểm tra cả kích thước và SHA-256 trước khi commit; file chỉ hiện trong `LIST` sau bước cuối.
- **Upload lỗi giữa chừng:** server nhớ mã lỗi, bỏ qua các khúc `FILE_DATA` sau đó và chỉ trả **một** RESPONSE lỗi khi gặp `FILE_END` để hai bên không lệch thứ tự frame.
- **Download 1 file:** `DOWNLOAD_BEGIN {id}` → `READY` kèm `{name, size, sha256}` → các `FILE_DATA` → `FILE_END {size, sha256}`. Nếu gặp `RESPONSE` giữa luồng nghĩa là tải lỗi.
- **Khóa & hủy:** trong lúc đang truyền, kết nối chỉ chấp nhận `CANCEL` và `LOGOUT` (mọi lệnh khác trả `INVALID_STATE`). Sau `CANCEL`, client đọc bỏ mọi frame cho tới khi gặp `RESPONSE`. Download giữ `LOCK_READ` tới khi `FILE_END` vào hàng đợi gửi; trong lúc đó `DELETE`, `RENAME`, `MOVE` nhận `BUSY` (nhiều client vẫn download đồng thời được).
- **Thư mục (`MANIFEST_PAGE` / `GET_MANIFEST`):**
  - `MANIFEST_PAGE`: cha phải đứng trước con; thư mục đã tồn tại trả `CONFLICT`; cả trang nằm trong một transaction SQLite nên một mục lỗi thì trang đó không tạo gì (các trang đã commit trước đó vẫn giữ).
  - `GET_MANIFEST`: duyệt DFS, phân trang kèm tổng số mục `total`; nếu có mục không được quyền đọc thì trả `FORBIDDEN` thay vì âm thầm bỏ sót; client phát hiện `total` thay đổi giữa các trang sẽ báo lỗi.

## Audit log và cầu nối Web

- Mọi thao tác auth (trừ `PING`), CRUD, tìm kiếm, đổi quyền (`GET_ACL`, `SET_VISIBILITY`, `GRANT`, `REVOKE`), và mỗi lượt truyền đã bắt đầu (`UPLOAD` / `DOWNLOAD`) ghi một dòng vào `audit_logs` gồm `user_id`, `action`, `resource_id`, `result`, `detail`, `created_at`. Tên lệnh lạ ghi thành `UNKNOWN_COMMAND`; lỗi/ngắt kết nối/hủy transfer ghi đúng `UPLOAD` hoặc `DOWNLOAD` với `IO_ERROR`. `DOWNLOAD OK` nghĩa là server đã xếp gửi hết tới `FILE_END`. Không bao giờ ghi mật khẩu, token, payload hay đường dẫn blob.
- **Cầu nối Web (`web/app.py`):** không chứa luật nghiệp vụ, không truy cập SQLite hay `storage/`, không nạp toàn bộ file vào RAM. `/api/command` chặn các lệnh nằm trong `RESERVED` (`LOGIN`, `LOGOUT`, `UPLOAD_BEGIN`, `DOWNLOAD_BEGIN`, `CANCEL`, `MANIFEST_PAGE`, `GET_MANIFEST`). Mỗi phiên Web giữ 3 kết nối TCP (1 control + 2 data song song), nên server 30 slot phục vụ tối đa khoảng 10 phiên Web đồng thời; phiên bỏ quên quá 30 phút sẽ tự đóng.
