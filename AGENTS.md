# Quy tắc dự án IT4062 — File Server (Nhóm 6)

## 1. Nguyên tắc cốt lõi: Bám sát Req — Đơn giản như bài tập HW
- Trước khi làm bất kỳ task nào, đọc kỹ đúng yêu cầu của ngày đó trong `IT4062_Nhom6_File_Server_Plan_10_ngay.md` và **chỉ triển khai đúng những gì yêu cầu**.
- Ưu tiên code **đơn giản, thẳng mạch, dễ đọc, dễ giải thích khi vấn đáp** (phong cách bài tập HW môn Lập trình mạng). Tuyệt đối không "bánh vẽ", không tự mở rộng thành server production.
- Ưu tiên dùng thẳng thư viện/API có sẵn: POSIX socket (`select`, `fcntl`), SQLite C API (`prepare`/`bind`/`step`/`finalize`), OpenSSL (`RAND_bytes`, `PKCS5_PBKDF2_HMAC`, `EVP_sha256`), `cJSON` (`cJSON_Parse`, `cJSON_CreateObject`, `cJSON_PrintUnformatted`).
- Phong cách viết C gọn gàng:
  - Ưu tiên **mảng tĩnh đơn giản** (như `clients[30]`, `locks[64]`, `reserves[64]`) thay vì danh sách liên kết `malloc`/`free` khi số lượng phần tử nhỏ và cố định.
  - Tách riêng từng nhánh lệnh rõ ràng (mỗi lệnh 1 khối `if` độc lập, ngắn gọn); không gộp nhiều lệnh vào 1 khối rồi kiểm tra lặp đi lặp lại.
  - Tránh `goto`, tránh con trỏ cấp 2 (`Entry **p`), tránh toán tử điều kiện `?:` lồng nhau và `for (;;)`.

## 2. Phân ranh giới trường hợp biên: Cái gì LÀM vs cái gì CHƯA LÀM

### Bắt buộc phải xử lý (trọng tâm môn LTM & yêu cầu đã đăng ký)
- **Mạng TCP non-blocking (`select`)**:
  - Giữ kiến trúc non-blocking + `select()` (không đổi sang blocking server).
  - Xử lý TCP cắt gói (split) và gộp gói (coalesce) qua header TLP 5 byte (`frame_peek` + `memmove`).
  - Xử lý gửi từng phần (`partial send` với `send_offset`), `EAGAIN`/`EWOULDBLOCK`, `EINTR`, `recv == 0` (EOF đóng client và xóa trắng session), bỏ qua `SIGPIPE`, và kiểm tra chỗ trống `send_buf` (backpressure cơ bản).
- **Database & Auth**:
  - Mở SQLite lúc khởi động, bật `PRAGMA foreign_keys = ON`, tự chạy `schema.sql` nếu là DB mới, giữ nguyên dữ liệu khi restart server.
  - Băm mật khẩu bằng PBKDF2-SHA256 + salt ngẫu nhiên 16 byte; `REGISTER` tạo `user` và thư mục `root` trong cùng 1 transaction (`BEGIN`/`COMMIT`/`ROLLBACK`); trùng `username` trả `CONFLICT`; sai user/pass trả `UNAUTHENTICATED`.
- **Tài nguyên, Quyền, Khóa & Thao tác file**:
  - Kiểm tra quyền qua `acl_can()` (owner / `PRIVATE` / `SHARED` / `PUBLIC` + quyền duyệt `x` trên các cha).
  - Cấm đổi tên / xóa / di chuyển thư mục gốc `root` (`parent_id == 0`).
  - Chặn `MOVE` tạo chu trình (`resource_is_descendant`), chặn sửa/xóa khi đang bị khóa (`BUSY`), chặn trùng tên (`CONFLICT`).
  - `COPY` tạo blob độc lập (`storage_key` mới), chia khúc 64 KiB theo vòng `select()` để không làm treo client khác, kiểm tra kích thước + SHA-256.
  - Ghi `audit_log()` vào bảng `audit_logs` (không ghi mật khẩu).

### Tạm thời CHƯA xử lý (tránh làm code phức tạp, khó hiểu)
- **Chưa làm bảo mật / chống tấn công nâng cao**:
  - Không viết parser/state machine lọc `\u0000` trong JSON (dùng thẳng `cJSON_Parse()`).
  - Không cần `CRYPTO_memcmp`, `OPENSSL_cleanse` (dùng `memcmp()` chuẩn của C cho trực quan).
  - Không viết các hàm kiểm tra đường dẫn từng ký tự kiểu `valid_temp()` / `valid_key()`.
  - Không làm `PRAGMA user_version` / kiểm đếm bảng schema phức tạp khi mở DB (chỉ kiểm tra bảng `users` đã tồn tại hay chưa).
- **Xử lý file trên đĩa làm đơn giản, trực tiếp**:
  - Tạo file tạm bằng `mkstemp()`, hoàn tất bằng `rename(tmp, dest)` (không dùng `link()` + `unlink()` rollback).
  - Khi `DELETE` file: xóa dòng trong SQLite rồi gọi thẳng `storage_remove_blob()` (`unlink()`). **Không** tạo `storage/trash/`, không làm `fatal_storage_error`, không `cleanup_pending`, không crash-recovery khi mất điện giữa chừng.
- **JSON & Phân trang làm đơn giản**:
  - Không serialize nháp từng phần tử để đo dung lượng 16 KiB trong `LIST`/`SEARCH` (chỉ cần giới hạn `limit` hợp lý, ví dụ tối đa 50 mục/trang).
  - Đọc ID số nguyên bằng kiểm tra đơn giản `cJSON_IsNumber` và `>= 1` (không cần `isfinite()` / `floor()` / giới hạn `2^53 - 1`).
  - Ghi `audit_log()` chỉ cần bỏ qua `PING`, không cần cơ chế whitelist chuỗi `|CMD|`.

## 3. Quy chuẩn comment
- Viết comment bằng tiếng Việt, ngắn gọn và đi thẳng vào ý chính — giúp người mới đọc code hiểu ngay luồng chạy.
- Đầu mỗi hàm: 1–3 dòng nêu rõ nhiệm vụ của hàm (và ghi ngắn gọn caller/giá trị trả về nếu cần). Không cần viết khung Doxygen dài dòng lặp lại tên tham số hiển nhiên.
- Trong thân hàm: comment theo từng bước lớn (`/* 1. ... */`, `/* 2. ... */`) và giải thích những chỗ dễ nhầm (ví dụ: vì sao phải gọi `command_dispatch` trước `memmove`, `parent_id == 0` là `root`, vì sao `LIMIT limit + 1`, 4 bước SQLite `prepare`/`bind`/`step`/`finalize`).

## 4. Quy trình thực hiện các task từng ngày (Ngày 5 → Ngày 10)
1. **Đọc đúng yêu cầu ngày hiện tại** trong `IT4062_Nhom6_File_Server_Plan_10_ngay.md` và xác định đúng phần việc của Hưng (tránh làm chồng sang phần của Hoàng).
2. **Thiết kế bản đơn giản nhất đạt yêu cầu trước**: ưu tiên luồng chính chạy đúng + các biên bắt buộc ở mục 2; không tự thêm lớp abstraction hay cơ chế phòng thủ chưa yêu cầu.
3. **Giữ contract giữa Hưng và Hoàng**: giữ ổn định các header giao tiếp (`frame.h`, `stream.h`, `resource.h`, `storage.h`, `locks.h`, `acl.h`, `transfer.h`). Nếu cần thay đổi chữ ký hàm, cập nhật đồng bộ test và ghi chú vào `docs/protocol.md`.
4. **Kiểm tra sau khi sửa**: biên dịch sạch với `-std=c11 -Wall -Wextra` (không warning) và chạy các bài test liên quan. Mục tiêu nghiệm thu chính thức là **Linux/WSL** (kết quả chạy trên macOS chỉ dùng để kiểm tra nhanh trong lúc viết code).
