# Quy tắc dự án IT4062 — File Server (Nhóm 6)

## 0. Ưu tiên số một: cách đơn giản nhất mà vẫn đúng và đủ requirement

Người đọc code là sinh viên phải tự giải thích từng dòng khi vấn đáp. Khi phân vân giữa hai cách, xét theo thứ tự:

1. **Đúng**: chạy đúng, không mất dữ liệu, không bỏ qua mã lỗi.
2. **Đủ**: đáp ứng `docs/requirement.txt` và các trường hợp bắt buộc ở mục 3.
3. **Đơn giản**: trong các cách đã đúng và đủ, chọn cách ít khái niệm mới nhất, đọc từ trên xuống là hiểu.

Tốc độ, tính tổng quát và khả năng mở rộng chỉ xét khi requirement đòi hỏi hoặc đã đo thấy chậm. Nếu đơn giản hóa làm sai hoặc thiếu yêu cầu thì không được đơn giản hóa.

**Trước khi viết**, dừng ở bước đầu tiên giải quyết được việc:
1. Requirement có cần không? Không thì bỏ.
2. Repo đã có hàm làm việc này chưa? Có thì gọi lại.
3. POSIX, SQLite, OpenSSL hoặc cJSON có sẵn không? Có thì dùng thẳng.
4. Sửa vài dòng hoặc một hằng số có đủ không? Đủ thì dừng.
5. Cuối cùng mới viết hàm mới; tạo file mới khi có nhóm nghiệp vụ mới.

**Tự kiểm trước khi báo xong:**
- [ ] Mỗi hàm làm một việc, handler dài khoảng 60 dòng trở xuống, lồng tối đa khoảng 3 cấp.
- [ ] Không có tham số, `struct`, macro hay hàm bọc "để dành sau này".
- [ ] Không dùng con trỏ hàm, macro sinh code hoặc bảng lệnh thay cho chuỗi `if / else if` dễ đọc. Muốn duyệt nhiều dòng thì viết thẳng vòng `while (step == SQLITE_ROW)`, không dùng callback.
- [ ] Hiểu một lệnh chỉ cần mở **một file nghiệp vụ**: câu SQL nằm ngay trong handler hoặc trong hàm đứng sát phía trên.
- [ ] Không kiểm tra lại điều mà hàm gọi nó đã kiểm.
- [ ] Không sửa file ngoài phạm vi task.
- [ ] Giải thích được mỗi nhánh `if` bằng một câu, gắn với requirement hoặc một lỗi có thể xảy ra thật.

Việc còn lại và thứ tự thực hiện nằm ở `docs/PLAN_FINAL.md` (file chỉ có trên máy, không được Git theo dõi).

## 1. Nguyên tắc cốt lõi: Bám sát Req — Code C mạch lạc, chia file theo chức năng
- Trước khi làm bất kỳ task nào, đọc kỹ đúng yêu cầu của ngày đó trong `IT4062_Nhom6_File_Server_Plan_10_ngay.md` (và `docs/requirement.txt`) và **chỉ triển khai đúng những gì yêu cầu**.
- Ưu tiên code **đơn giản, thẳng mạch, dễ đọc, dễ giải thích khi vấn đáp** (phong cách bài tập lớn môn Lập trình mạng). Tuyệt đối không "bánh vẽ", không tự mở rộng thành server production.
- Ưu tiên dùng thẳng thư viện/API có sẵn: POSIX socket (`select`, `fcntl`), SQLite C API (`prepare`/`bind`/`step`/`finalize`), OpenSSL (`RAND_bytes`, `PKCS5_PBKDF2_HMAC`, `EVP_sha256`), `cJSON` (`cJSON_Parse`, `cJSON_CreateObject`, `cJSON_PrintUnformatted`).

## 2. Phong cách code C chuẩn (học theo cấu trúc mẫu `filesharingsystem`, giữ đúng kiến trúc IT4062)

### Tổ chức module & phân tách hàm
- **Chia file theo chức năng, KHÔNG chia theo tầng** (đọc code phải nhảy qua ít file nhất):
  - Mỗi nhóm lệnh nằm trọn trong một file, gồm cả handler lẫn SQL: `auth.c`, `resource.c`, `search.c`, `acl.c`, `copy.c`, `transfer.c`, `manifest.c`. **Không** tạo lại các file kiểu `*_handlers.c`.
  - Hàm chỉ được gọi ở một chỗ thì viết thẳng vào chỗ đó. Chỉ tách hàm khi có từ hai nơi dùng, khi test C gọi trực tiếp, hoặc khi hàm quá dài.
  - Đầu mỗi file `.c` có vài dòng nói file làm gì và luồng chính; trong file chia phần bằng `/* ==== 1. Tên phần ==== */`.
  - `main.c` giữ thật gọn: chỉ đọc tham số CLI, tạo listener socket, khởi tạo DB/storage, in log khởi động rồi gọi vòng lặp sự kiện `run_server_loop()`.
  - **Dispatcher mỏng (thin dispatcher)**: bộ điều phối lệnh (`command_dispatch`) chỉ parse khung request, kiểm tra phiên/trạng thái chung, rồi rẽ nhánh `if / else if` gọn gàng gọi thẳng vào từng hàm `handle_<lenh>(...)` riêng biệt — **không nhồi logic nhiều lệnh vào một hàm dài hàng trăm dòng**.
  - **1 hàm handler = 1 lệnh cụ thể** (ví dụ: `handle_register`, `handle_login`, `handle_list`, `handle_mkdir`, `handle_rename`, `handle_delete`, `handle_move`, `handle_copy`, `handle_search`...), gom nhóm theo file nghiệp vụ (`auth`, `resources`, `copy`, `permissions`, `transfer`).
- **Luồng chuẩn bên trong mỗi hàm handler** (viết thẳng từ trên xuống dưới, **fail-fast / return sớm** để tránh lồng `if/else` quá sâu):
  1. Kiểm tra & parse tham số đầu vào (sai trả `BAD_REQUEST` ngay).
  2. Kiểm tra điều kiện nghiệp vụ, quyền `acl_can()` và khóa tranh chấp `locks`.
  3. Chạy SQL ngay tại đây bằng `db_prepare()` + `bind` + `db_finish_write()`; nhiều câu ghi thì bọc trong `db_begin()` / `db_end(r)`.
  4. Đóng gói dữ liệu phản hồi và trả về `Result`.
- **Hằng số & đặt tên nhất quán theo tầng**:
  - Gom tên lệnh, kích thước buffer và mã trạng thái thành hằng số/`#define` hoặc `enum` rõ ràng (tránh lặp chuỗi/số cứng rải rác).
  - Đặt tên hàm theo tiền tố vai trò: `handle_*` (xử lý lệnh), `dispatch_*` (điều phối), `auth_*` / `resource_*` / `storage_*` / `lock_*` / `acl_*` / `audit_*` (nghiệp vụ & dữ liệu), `static` cho mọi hàm trợ giúp nội bộ trong file `.c`.
- **Cách viết C sạch, dễ đọc**:
  - Thụt lề **4 dấu cách (4 spaces)**, dùng ngoặc nhọn K&R (`if (...) {`), **một câu lệnh trên một dòng**, tên biến rõ nghĩa.
  - Ưu tiên **mảng tĩnh đơn giản** (như `clients[30]`, `locks[64]`, `reserves[64]`) thay vì danh sách liên kết `malloc`/`free` khi số lượng phần tử nhỏ và cố định.
  - Luôn kiểm tra con trỏ `NULL`, kiểm tra giới hạn kích thước buffer (`snprintf`, đảm bảo kết thúc `'\0'`), và giải phóng tài nguyên (`sqlite3_finalize`, `fclose`, `cJSON_Delete`, `free`) trên mọi nhánh trả về.
  - Tránh `goto`, tránh con trỏ cấp 2 (`Entry **p`; ngoại lệ là tham số trả về như `cJSON **data`, `FILE **out`), tránh toán tử điều kiện `?:` lồng nhau và `for (;;)`. Chỉ tách helper khi có nghiệp vụ hoặc tái sử dụng rõ ràng.
  - Log console/stderr dùng tiền tố ngắn gọn nhất quán (vd: `[server]`, `[audit]`), **tuyệt đối không log mật khẩu, salt/hash, token hay nội dung binary file**.

### Mẫu học từ `filesharingsystem`

Repo mẫu nằm cạnh repo này: `../filesharingsystem`. Chỉ mở khi cần xem cách viết.

| Điểm nên học | Xem ở đâu trong repo mẫu | Áp dụng vào IT4062 |
|---|---|---|
| Dispatcher là chuỗi `if / else if`, mỗi lệnh gọi một hàm | `TCP_Server/handlers/request_dispatcher.c` | `command.c` chỉ parse, rẽ nhánh, ghi audit, trả lời |
| Handler ngắn: đọc tham số → kiểm quyền → gọi DB → trả lời | `handle_rename_file`, `handle_move_file` trong `TCP_Server/handlers/file_handlers.c` | `Result handle_xxx(Client *c, const cJSON *args, cJSON **data)` |
| Điều kiện sai thì trả lỗi và `return` ngay | `handle_leave_group` trong `TCP_Server/handlers/group_handlers.c` | `if (r != RESULT_OK) return r;` |
| Hàm DB nhỏ, mỗi hàm một câu truy vấn, tên nói rõ việc | `db_is_group_admin`, `db_check_group_exists` trong `database/database.c` | `resource_*`, `auth_*`, `acl_*` với SQLite `prepare`/`bind` |
| Giữ phần dư của TCP stream bằng bộ đệm và `memmove` | `client_thread` trong `TCP_Server/connection_handler.c` | `dispatch_buffer()` với header 5 byte |
| Truyền file bằng vòng đọc/ghi từng khúc | `handle_upload_request`, `handle_download_request` | Mỗi lượt `select()` xử lý một khúc 64 KiB, không lặp đến hết file |
| Hằng số chung gom một chỗ | `common/protocol.h` | `types.h`, `frame.h` |

**Khung chuẩn của một handler** (viết theo khung này, không thêm tầng trung gian):

```c
Result handle_cwd(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;

    /* 1. Đọc và kiểm tra tham số. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) return BAD_REQUEST;

    /* 2. Kiểm tra tài nguyên và quyền. */
    Resource target;
    Result r = resource_get(id, &target);
    if (r != RESULT_OK) return r;
    if (target.kind != RESOURCE_DIR) return BAD_REQUEST;
    r = acl_can(c->user_id, id, ACTION_TRAVERSE);
    if (r != RESULT_OK) return r;

    /* 3. Thực hiện và trả kết quả. */
    c->cwd_id = id;
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "cwd_id", (double)id);
    return RESULT_OK;
}
```

### Giới hạn khi tham khảo `filesharingsystem` (KHÔNG mang lỗi cũ sang IT4062)
- Chỉ học **cách chia file, tách handler mỏng, đặt tên rõ ràng và luồng code thẳng mạch**.
- **KHÔNG** dùng các kỹ thuật không khớp yêu cầu nhóm 6 trong repo tham khảo: không đổi sang `pthread` blocking-per-client, không dùng giao thức text CRLF, không dùng MySQL, **tuyệt đối không** dùng `sprintf` nối chuỗi SQL (luôn dùng SQLite prepared statements + bind tham số).
- **KHÔNG** chép các lỗi sau của repo mẫu: băm mật khẩu bằng SHA-256 không salt; gọi `recv()` một lần rồi coi là đủ một thông điệp; bỏ qua kết quả `fwrite()`/`fclose()`; dùng tên file do client gửi làm đường dẫn trên đĩa; lặp đến khi truyền xong cả file trong handler (sẽ chặn mọi client khác trong vòng `select()`); viết logic LOGIN/REGISTER ngay trong vòng nhận dữ liệu.

## 3. Phân ranh giới trường hợp biên: Cái gì LÀM vs cái gì CHƯA LÀM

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
  - `COPY` tạo blob độc lập (`storage_key` mới), chia khúc 64 KiB theo vòng `select()` để không làm treo client khác và kiểm tra số byte (upload và download kiểm tra cả kích thước lẫn SHA-256).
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
  - Không serialize nháp từng phần tử để đo dung lượng 16 KiB trong `LIST`/`SEARCH` (`LIST` mặc định/tối đa 20 mục/trang, `SEARCH` tối đa 50 mục/trang và kiểm tổng chuỗi JSON sau khi build không vượt `CONTROL_MAX`).
  - Ghi `audit_log()` chỉ cần bỏ qua `PING`, không cần cơ chế whitelist chuỗi `|CMD|`.

## 4. Quy chuẩn comment Doxygen tiếng Việt (BẮT BUỘC)
- **Mọi hàm C** (cả hàm public trong `.h`/`.c` và hàm `static` nội bộ) phải có khối comment **Doxygen chuẩn tiếng Việt** ngay phía trên hàm:
  - Dùng đúng cú pháp Doxygen `/** ... */` với các tag chuẩn: `@brief`, `@param[in]`, `@param[out]`, `@param[in,out]`, `@return`.
  - **Không dùng** tag phi chuẩn như `@function` (dù repo tham khảo `filesharingsystem` có dùng).
  - Nêu rõ: mục đích hàm (`@brief`), điều kiện gọi (precondition) hoặc luồng chính nếu phức tạp, ý nghĩa từng tham số với chiều truyền `[in]`/`[out]`/`[in,out]`, **tất cả các nhánh trả về/mã lỗi** ở `@return`, và ghi rõ **ownership / cleanup** khi hàm mượn buffer, cấp phát bộ nhớ, mở `FILE*`, hay giữ lock/transaction. Không chỉ lặp lại tên hàm.
- **Mẫu Doxygen chuẩn cho hàm C:**
  ```c
  /**
   * @brief Mô tả ngắn gọn chức năng chính của hàm.
   *
   * Mô tả thêm điều kiện gọi, luồng xử lý, quyền sở hữu dữ liệu (ownership)
   * hoặc tác dụng phụ/dọn dẹp tài nguyên khi cần thiết.
   *
   * @param[in]     user_id  ID người dùng đã đăng nhập.
   * @param[in,out] client   Trạng thái kết nối socket hiện tại.
   * @param[out]    out      Vùng ghi kết quả do caller cấp phát.
   * @return RESULT_OK nếu thành công; BAD_REQUEST khi tham số sai;
   *         NOT_FOUND nếu không tồn tại; IO_ERROR khi SQLite/file lỗi.
   */
  ```
- **Comment trong thân hàm** (quan trọng hơn khối Doxygen; Doxygen giữ ngắn, giải thích để trong thân hàm):
  - Viết cho người mới đọc lần đầu: mỗi bước nói **làm gì và vì sao phải làm vậy**, ví dụ "xóa DB trước rồi mới xóa file, vì làm ngược lại mà DB lỗi thì mất dữ liệu".
  - Comment tiếng Việt theo từng bước lớn (`/* 1. ... */`, `/* 2. ... */`) để người đọc lần theo luồng xử lý dễ dàng.
  - Ở các chỗ quan trọng của môn LTM và lời gọi thư viện chính, giải thích **tác dụng, tham số/flag và lý do xử lý**: `socket`/`select`/`fcntl`, byte order (`htonl`/`ntohl`), giữ phần dư & `memmove`, cập nhật `send_offset`, chờ `EAGAIN`/`EINTR`, dừng đọc khi `send_buf` thiếu chỗ (backpressure), vòng đời SQLite (`prepare`/`bind`/`step`/`finalize`, `BEGIN`/`COMMIT`/`ROLLBACK`), OpenSSL, `cJSON`, và file POSIX.
  - Không comment máy móc những câu lệnh hiển nhiên; không ghi chú tính năng chưa implement như thể đã chạy.

## 5. Quy trình thực hiện và kiểm thử
1. **Đọc đúng yêu cầu** trong `docs/requirement.txt` và `docs/PLAN_FINAL.md`, bám sát danh sách tính năng đã đăng ký.
2. **Thiết kế bản đơn giản nhất đạt yêu cầu trước**: ưu tiên luồng chính chạy đúng + các trường hợp biên bắt buộc ở mục 3; không tự thêm lớp abstraction hay cơ chế phòng thủ chưa yêu cầu.
3. **Giữ ổn định các header giao tiếp** (`frame.h`, `client.h`, `resource.h`, `storage.h`, `locks.h`, `acl.h`, `transfer.h`; lưu ý `transfer.h` và `locks.h` đã đổi chữ ký: `transfer_on_frame`/`transfer_on_writable` trả `int`, bổ sung `transfer_abort`, còn `lock_busy_tree`/`reservation_busy_tree` nhận `int *busy` và trả `Result`). Nếu cần thay đổi chữ ký hàm, protocol hoặc schema, cập nhật đồng bộ test và ghi rõ ảnh hưởng trong `docs/protocol.md`.
4. **Kiểm tra sau khi sửa**: biên dịch sạch với `-std=c11 -Wall -Wextra` (không warning) và chạy đầy đủ test (`make -C server test`), không xóa hay làm yếu test để pass. Mục tiêu nghiệm thu chính thức là **Linux/WSL** (kết quả trên macOS không thay thế nghiệm thu Linux).
