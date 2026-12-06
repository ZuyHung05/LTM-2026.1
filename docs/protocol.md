# TLP v1

Header 5 byte: Type uint8 + Length uint32 big-endian, rồi đúng Length byte payload (length không gồm header). Type 1 REQUEST, 2 RESPONSE, 3 FILE_DATA, 4 FILE_END. Control/end JSON UTF-8 tối đa 16384 byte; data binary tối đa 65536 byte. Buffer nhận/gửi 131072 byte/client. Không dùng C struct làm wire header.

Một control request outstanding/socket; response đúng thứ tự. Parser giữ phần dư, hỗ trợ split/coalesce; DATA chứa NUL/CRLF không có ý nghĩa phân cách. Payload mượn buffer đến khi dispatch kết thúc. Size/counter uint64_t, JSON integer trong giới hạn chính xác JS.

## Đã triển khai

PING không cần login: `{"cmd":"PING","args":{}}` → `{"ok":true,"code":"OK","data":{"message":"PONG"}}`.

JSON/request sai hoặc lệnh chưa hỗ trợ trả RESPONSE `ok:false,code:BAD_REQUEST,message`. DATA/END khi không có transfer trả INVALID_STATE. Các lỗi trên giữ connection. Type/length sai hoặc client gửi RESPONSE đóng socket. EOF giữa frame dọn connection.

Ngày 2 phần Hưng: `REGISTER` và `LOGIN` nhận `username,password`; `REGISTER` tạo user và root nhưng chưa login. `LOGIN` gắn user/root vào socket. `LOGOUT` xóa session nhưng giữ socket. `GET_PROFILE` và `UPDATE_PROFILE` cần login; UPDATE nhận `display_name`. Profile trả `{id,root_id,username,display_name}`; không trả salt/hash. REGISTER/LOGIN khi đang login trả INVALID_STATE. Sai password hoặc username chưa có trả UNAUTHENTICATED; trùng username khi REGISTER trả CONFLICT.

Username 3–32 ký tự ASCII chữ/số/gạch dưới; password 8–128 byte; display_name tối đa 100 byte UTF-8 và được phép rỗng. Trường thiếu/sai kiểu trả BAD_REQUEST. DB SQLite tạo từ schema khi khởi động, một root PRIVATE/owner; user và root commit cùng transaction. Hash dùng salt 16 byte, PBKDF2-HMAC-SHA256 600000 vòng, 32 byte. Một user có thể login nhiều socket độc lập.

Trạng thái nghiệm thu: SQLite/auth và các test C độc lập đã qua trên macOS; chưa build toàn server hoặc chạy TCP integration/Linux. Phần Hoàng (transfer, TCP client, bridge) chưa tích hợp.

## Ngày 3 phần Hưng đã có trong source

`LIST`, `CWD`, `MKDIR`, `RENAME` nhận REQUEST JSON và yêu cầu LOGIN. ID là số nguyên dương; `after_id` của LIST nhận 0. `parent_id` bỏ qua ở LIST/MKDIR nghĩa là `cwd_id` của socket. `LIST` mặc định 50 mục, tối đa 100, sắp xếp ID tăng dần; response `data.items` gồm `id,parent_id,owner_id,name,kind,visibility,size`, `next_after_id` là ID cuối đã xét hoặc `null` khi hết. Mục không được quyền xem bị lọc. `CWD {id}` trả `{cwd_id}`. `MKDIR {parent_id?,name}` trả `{id}`. `RENAME {id,name}` trả `{id,name}`; chỉ đổi metadata, root không đổi tên được.

Tên dài 1–255 byte, không nhận `.`, `..`, slash, backslash hay control. Trùng tên trả CONFLICT, tài nguyên bận trả BUSY. ACL tối thiểu có owner, PRIVATE, SHARED từ bảng `acl`, PUBLIC đọc/duyệt. LIST cần `r+x`, CWD cần `x`, MKDIR cần `w+x` trên cha, RENAME cần owner và `w+x` trên cha. Owner của tài nguyên nằm dưới thư mục người khác vẫn cần `x` trên từng thư mục cha; truy cập trực tiếp một tài nguyên SHARED/PUBLIC được xem là điểm bắt đầu, không lộ các cha PRIVATE. Chưa có GRANT/REVOKE; test tạo fixture ACL qua SQLite. API storage/lock/reservation và `resource_commit_upload` đã viết cho Hoàng gọi; `storage_open_blob(key,&file)` bổ sung cách mở blob chỉ đọc chung cho COPY/DOWNLOAD, caller phải `fclose`. Giao thức UPLOAD vẫn chờ transfer tích hợp. Nghiệm thu Linux/TCP thực tế còn cần build và chạy test với đủ cJSON/OpenSSL/pkg-config.

## Ngày 4 phần Hưng

`DELETE {id}` yêu cầu owner và `w+x` ở cha; root bị từ chối, thư mục ngày 4 phải rỗng, lock/reservation trong cây trả `BUSY`. Thành công trả `{id,cleanup_pending}`. File được chuyển vào `storage/trash` trước khi xóa metadata; `cleanup_pending:true` nghĩa là xóa logic đã thành công và rác sẽ được dọn khi khởi động lại. Xóa thư mục đang là cwd đặt cwd của mọi phiên liên quan về root riêng của họ.

`MOVE {id,dest_parent_id}` yêu cầu owner nguồn và `w+x` ở cha nguồn/đích. Không nhận root, self hoặc descendant; tên trùng trả `CONFLICT`. Thành công trả `{id,parent_id}` và chỉ đổi `parent_id` trong SQLite, giữ nguyên blob và ID.

`COPY {id,dest_parent_id}` ngày 4 chỉ nhận FILE. Server kiểm quyền đọc nguồn và tạo ở đích, giữ read lock/reservation, copy tối đa 64 KiB mỗi lượt event loop. Client nhận đúng một RESPONSE cuối `{id}` khi metadata và blob độc lập đã commit, hoặc lỗi nếu job thất bại. Không có ACK/chunk/progress cho COPY nội bộ. Trên cùng socket, request tiếp theo chờ COPY kết thúc; socket khác vẫn được phục vụ. Bỏ kết nối giữa chừng dọn job/temp/lock.

Audit lưu user/action/resource/result và thời gian từ SQLite. Thất bại ghi audit được báo stderr, không thay đổi kết quả nghiệp vụ đã commit. Chưa có handler transfer của Hoàng; test COPY dùng blob fixture thật.

## Contract những ngày tiếp theo — chưa implement

Mọi lệnh ngoài PING/REGISTER/LOGIN cần session đã login. Request `{cmd,args}`; thành công `{ok:true,code:"OK",data:{...}}`, lỗi `{ok:false,code,message}`.

| Lệnh | args | Kết quả |
|---|---|---|
| REGISTER/LOGIN | username,password | user/profile; LOGIN gắn session socket |
| LOGOUT/GET_PROFILE | object rỗng | reset session/profile |
| UPDATE_PROFILE | display_name | profile |
| LIST | parent_id,limit,after_id | items và cursor |
| CWD/MKDIR | id / parent_id,name | cwd/id mới |
| RENAME/DELETE | id,name / id | kết quả |
| COPY/MOVE | id,dest_parent_id | id/kết quả |
| SEARCH | query,limit,after_id | id/name/path/owner/kind/permissions |
| LIST_SHARED/LIST_PUBLIC | limit,after_id | items/cursor |
| GET_ACL/SET_VISIBILITY | id / id,visibility | ACL/quyền |
| GRANT/REVOKE | id,username,permissions / id,username | kết quả; chỉ owner |
| UPLOAD_BEGIN/DOWNLOAD_BEGIN | parent_id,name,size / id | READY |
| FOLDER_BEGIN/MANIFEST_PAGE | parent_id,name / entries | mapping path/ID; cha trước con |
| FOLDER_END/GET_MANIFEST | object rỗng / root_id,cursor | batch result/page |

Transfer: idle → BEGIN/READY → DATA → END(size,sha256 hex) → DONE/idle; lỗi cleanup. Một transfer/socket, không ACK mỗi chunk. Upload chưa DONE không hiện listing. Download giữ lock đến END flush/disconnect. Manifest phải giữ thư mục rỗng, phân trang như LIST/SEARCH để vừa control limit.

Mã lỗi chung: BAD_REQUEST, UNAUTHENTICATED, FORBIDDEN, NOT_FOUND, CONFLICT, BUSY, INVALID_STATE, TOO_LARGE, IO_ERROR, INTEGRITY_ERROR, INTERNAL_ERROR.
