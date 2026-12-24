# TLP v1

Header 5 byte: Type uint8 + Length uint32 big-endian, rồi đúng Length byte payload (length không gồm header). Type 1 REQUEST, 2 RESPONSE, 3 FILE_DATA, 4 FILE_END. Control/end JSON UTF-8 tối đa 16384 byte; data binary tối đa 65536 byte. Buffer nhận/gửi 131072 byte/client. Không dùng C struct làm wire header.

Một control request outstanding/socket; response đúng thứ tự. Parser giữ phần dư, hỗ trợ split/coalesce; DATA chứa NUL/CRLF không có ý nghĩa phân cách. Payload mượn buffer đến khi dispatch kết thúc. Size/counter uint64_t, JSON integer trong giới hạn chính xác JS.

## Đã triển khai

PING không cần login: `{"cmd":"PING","args":{}}` → `{"ok":true,"code":"OK","data":{"message":"PONG"}}`.

JSON/request sai hoặc lệnh chưa hỗ trợ trả RESPONSE `ok:false,code:BAD_REQUEST,message`. DATA/END khi không có transfer trả INVALID_STATE. Các lỗi trên giữ connection. Type/length sai hoặc client gửi RESPONSE đóng socket. EOF giữa frame dọn connection.

Ngày 2 phần Hưng: `REGISTER` và `LOGIN` nhận `username,password`; `REGISTER` tạo user và root nhưng chưa login. `LOGIN` gắn user/root vào socket. `LOGOUT` xóa session nhưng giữ socket. `GET_PROFILE` và `UPDATE_PROFILE` cần login; UPDATE nhận `display_name`. `CHANGE_PASSWORD` cần login, nhận `old_password,new_password` (8–128 byte): mật khẩu cũ sai trả `FORBIDDEN`, đổi thành công trả `data:{}` và **giữ nguyên các phiên khác đang đăng nhập** của cùng tài khoản. Profile trả `{id,root_id,username,display_name}`; không trả salt/hash. REGISTER/LOGIN khi đang login trả `INVALID_STATE`. Sai password hoặc username chưa có trả `UNAUTHENTICATED`; trùng username khi REGISTER trả `CONFLICT`. Mỗi kết nối TCP bị giới hạn tối đa `5` lần `LOGIN` sai liên tiếp: từ lần thứ 6 trở đi `LOGIN` trả `FORBIDDEN` ngay mà không chạy PBKDF2 (kết nối lại socket mới được thử tiếp; đăng nhập đúng đặt bộ đếm về 0).

Username 3–32 ký tự ASCII chữ/số/gạch dưới (**phân biệt hoa/thường**); password 8–128 byte; display_name tối đa 100 byte UTF-8 và được phép rỗng. Trường thiếu/sai kiểu trả `BAD_REQUEST`. DB SQLite tạo từ schema khi khởi động, một root PRIVATE/owner; user và root commit cùng transaction. Hash dùng salt 16 byte, PBKDF2-HMAC-SHA256 600000 vòng, 32 byte. Một user có thể login nhiều socket độc lập.

Trạng thái tích hợp: toàn bộ server C và bộ test C + TCP Python của phần Hưng đã chạy ổn định (nghiệm thu chính thức thực hiện trên Linux/WSL). Phần Hoàng (ACL lệnh quản lý quyền, transfer thật, TCP client và Web bridge) chưa tích hợp.

## Ngày 3 phần Hưng đã có trong source

`LIST`, `CWD`, `MKDIR`, `RENAME` nhận REQUEST JSON và yêu cầu LOGIN. ID là số nguyên dương; `after_id` của LIST nhận 0. `parent_id` bỏ qua ở LIST/MKDIR nghĩa là `cwd_id` của socket. `LIST` mặc định/tối đa 50 mục, sắp xếp ID tăng dần; response `data.items` gồm `id,parent_id,owner_id,name,kind,visibility,size,permissions`, `next_after_id` là ID cuối đã xét hoặc `null` khi hết. Mục không được quyền xem bị lọc. `CWD {id}` trả `{cwd_id}`. `MKDIR {parent_id?,name}` trả `{id}`. `RENAME {id,name}` trả `{id,name}`; chỉ đổi metadata, root không đổi tên được.

`SEARCH {query,limit?,after_id?}` tìm substring literal trong tên bằng SQLite `LIKE` (các ký tự `%`, `_`, `\\` được escape; **chỉ bỏ qua hoa/thường với ký tự ASCII không dấu**); `LIST_SHARED {limit?,after_id?}` lấy mục được cấp quyền SHARED; `LIST_PUBLIC {limit?,after_id?}` lấy mục PUBLIC. Cả ba yêu cầu login, mặc định `limit=20`, tối đa 50. `data.items` trả `id,parent_id,owner_id,owner,name,kind,visibility,size,logical_path,permissions`; direct mount của người khác có `parent_id=0` để không lộ cha PRIVATE. Khi `logical_path` dài vượt 1024 byte, server giữ phần đuôi và rút gọn các thư mục cha phía trên bằng tiền tố `/...` thay vì lỗi `TOO_LARGE`. Cursor là ID ứng viên cuối **đã xét**, kể cả mục bị ACL loại; trang có thể rỗng nhưng vẫn có `next_after_id` để đi tiếp. Không có trang sau thì cursor `null`. Khi JSON vượt 16 KiB, server trả `TOO_LARGE`; client thử lại cùng cursor với limit nhỏ hơn.

Tên dài 1–255 byte, không nhận `.`, `..`, slash, backslash hay control. Trùng tên trả CONFLICT, tài nguyên bận trả BUSY. ACL tối thiểu có owner, PRIVATE, SHARED từ bảng `acl`, PUBLIC đọc/duyệt. LIST cần `r+x`, CWD cần `x`, MKDIR cần `w+x` trên cha, RENAME cần owner và `w+x` trên cha. Owner của tài nguyên nằm dưới thư mục người khác vẫn cần `x` trên từng thư mục cha; truy cập trực tiếp một tài nguyên SHARED/PUBLIC được xem là điểm bắt đầu, không lộ các cha PRIVATE. Chưa có GRANT/REVOKE; test tạo fixture ACL qua SQLite. API storage/lock/reservation và `resource_commit_upload` đã viết cho Hoàng gọi; `storage_open_blob(key,&file)` bổ sung cách mở blob chỉ đọc chung cho COPY/DOWNLOAD, caller phải `fclose`. Giao thức UPLOAD vẫn chờ transfer tích hợp. Nghiệm thu Linux/TCP thực tế còn cần build và chạy test với đủ cJSON/OpenSSL/pkg-config.

## Ngày 4 phần Hưng

`DELETE {id}` yêu cầu owner và `w+x` ở cha cho mọi mục trong cây; root bị từ chối, lock/reservation trong cây trả `BUSY`. Server xóa metadata con trước cha trong một transaction rồi gọi `unlink()` cho blob; thành công trả `{id}`. Nếu xóa blob lỗi sau commit thì trả `IO_ERROR`, metadata đã bị xóa. Mọi phiên đang đứng trong cây bị xóa được đưa về root riêng.

Snapshot cây cho DELETE/COPY tối đa 5000 node và 64 tầng; quá giới hạn trả `TOO_LARGE` trước khi sửa. API `lock_busy_tree_checked` và `reservation_busy_tree_checked` trả `Result` cùng cờ busy để handler phân biệt lỗi SQLite với tài nguyên rảnh; các hàm `*_busy_tree` cũ vẫn dùng được trong test/caller cũ.

`MOVE {id,dest_parent_id}` yêu cầu owner nguồn và `w+x` ở cha nguồn/đích. Không nhận root, self hoặc descendant; tên trùng trả `CONFLICT`. Thành công trả `{id,parent_id}` và chỉ đổi `parent_id` trong SQLite, giữ nguyên blob và ID.

`COPY {id,dest_parent_id}` nhận FILE hoặc DIR (cả cây, gồm thư mục rỗng). Server kiểm quyền đọc mọi node nguồn và quyền tạo ở đích, giữ read lock/reservation, copy tối đa 64 KiB mỗi lượt event loop. Mỗi FILE có blob/key độc lập; chỉ sau khi mọi blob đủ size/SHA-256, server publish metadata cây trong một transaction. Client nhận đúng một RESPONSE cuối `{id}` khi commit xong, hoặc lỗi nếu job thất bại. Không có ACK/chunk/progress cho COPY nội bộ. Trên cùng socket, request tiếp theo chờ COPY kết thúc; socket khác vẫn được phục vụ. Bỏ kết nối giữa chừng dọn job/temp/lock/blob chưa publish. COPY DIR vào chính nó hoặc con cháu trả `BAD_REQUEST`.

Audit lưu user/action/resource/result và thời gian từ SQLite. Mọi tên lệnh lạ không thuộc danh sách lệnh hợp lệ được ghi thành `UNKNOWN_COMMAND` để tránh lộ dữ liệu client gửi nhầm. Thất bại ghi audit được báo stderr, không thay đổi kết quả nghiệp vụ đã commit. Khi Hoàng thay stub bằng transfer thật, gọi `audit_log(user_id, "UPLOAD", resource_id, "OK", NULL)` **sau** khi file và metadata đã commit; lỗi/EOF ghi một kết quả cuối như `IO_ERROR` sau cleanup. Không đưa password, token, payload hoặc đường dẫn blob vào `detail`. Chưa có handler transfer thật của Hoàng; test COPY dùng blob fixture thật.
Với LOGIN/GET_PROFILE/UPDATE_PROFILE/CHANGE_PASSWORD, `resource_id` là SQL NULL vì `data.id` là user ID hoặc rỗng; REGISTER thành công ghi `root_id` vào `resource_id`.

## Giới hạn hệ thống

- Cây thao tác (`DELETE`/`COPY`/`RENAME`/`MOVE` thư mục): tối đa `5000` node và `64` tầng; vượt quá trả `TOO_LARGE`.
- Tìm kiếm `SEARCH`: chỉ bỏ qua hoa/thường với ký tự ASCII không dấu; đường dẫn `logical_path` vượt 1024 byte được rút gọn bằng `/...`.
- Tài khoản: `username` phân biệt hoa/thường; tối đa `5` lần `LOGIN` sai liên tiếp trên mỗi kết nối TCP.

## Contract các lệnh đã implement (phần Hưng)

Mọi lệnh ngoài `PING`/`REGISTER`/`LOGIN` cần session đã login. Request `{cmd,args}`; thành công `{ok:true,code:"OK",data:{...}}`, lỗi `{ok:false,code,message}`.

| Lệnh | args | Kết quả |
|---|---|---|
| PING | object rỗng | `{message:"PONG"}` |
| REGISTER / LOGIN | username, password | profile (`{id,root_id,username,display_name}`); LOGIN gắn session socket |
| LOGOUT / GET_PROFILE | object rỗng | reset session / profile |
| UPDATE_PROFILE | display_name | profile mới |
| CHANGE_PASSWORD | old_password, new_password | `{}` (giữ các phiên khác đang đăng nhập) |
| LIST | parent_id?, limit?, after_id? | `items` và `next_after_id` |
| CWD / MKDIR | id / parent_id?, name | `{cwd_id}` / `{id}` |
| RENAME / DELETE | id, name / id | `{id,name}` / `{id}` |
| COPY / MOVE | id, dest_parent_id | `{id}` / `{id,parent_id}` |
| SEARCH | query, limit?, after_id? | `items` (id/name/logical_path/owner/kind/permissions) và cursor |
| LIST_SHARED / LIST_PUBLIC | limit?, after_id? | `items` và cursor |

## Contract chưa implement (chờ tích hợp / gate D2)

| Lệnh | args | Kết quả |
|---|---|---|
| GET_ACL / SET_VISIBILITY | id / id, visibility, recursive? | ACL / quyền |
| GRANT / REVOKE | id, username, permissions, recursive? / id, username, recursive? | kết quả; chỉ owner |
| UPLOAD_BEGIN / DOWNLOAD_BEGIN | parent_id, name, size / id | READY |
| FOLDER_BEGIN / MANIFEST_PAGE | parent_id, name / entries | mapping path/ID; cha trước con |
| FOLDER_END / GET_MANIFEST | object rỗng / root_id, cursor | batch result / page |

Transfer: idle → BEGIN/READY → DATA → END(size,sha256 hex) → DONE/idle; lỗi cleanup. Một transfer/socket, không ACK mỗi chunk. Upload chưa DONE không hiện listing. Download giữ lock đến END flush/disconnect. Manifest phải giữ thư mục rỗng, phân trang như LIST/SEARCH để vừa control limit.

Hiện phần Hoàng chưa có `transfer/transfer.c`; build mặc định dùng `compat/hoang_transfer_stub.c` (`// TODO(Hoang): temporary stub`). Các lệnh BEGIN/manifest và frame DATA/END được chuyển qua `transfer.h`, stub chỉ trả `INVALID_STATE`, không trả READY/DONE. Khi Hoàng bàn giao, build với `make -C server TRANSFER_SOURCE=transfer/transfer.c`; chỉ chọn một source. Ba hàm `transfer_on_frame`, `transfer_on_writable`, `transfer_cleanup` giữ chữ ký cũ; bổ sung `transfer_wants_writable` để loop chỉ theo dõi writable lúc download cần sinh chunk, tránh spin khi upload chờ DATA. LOGOUT/EOF gọi cleanup trước khi reset session/slot.

Mã lỗi chung: BAD_REQUEST, UNAUTHENTICATED, FORBIDDEN, NOT_FOUND, CONFLICT, BUSY, INVALID_STATE, TOO_LARGE, IO_ERROR, INTEGRITY_ERROR, INTERNAL_ERROR.
