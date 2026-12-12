# Báo cáo tiến độ phần Hưng ngày 5–10

Trạng thái: **core Hưng đã build/test trên Linux; nghiệm thu chung chưa đủ gate Hoàng/30 GB**. Nhánh `feat/hung-days-5-to-10`; baseline `main` tại `010157f`, commit kiểm clone sạch `07a7971e278e9924905b476b559ffce4abda2bd0`. Quy tắc `AGENTS.md` do người dùng cập nhật trước lúc triển khai đã được giữ nguyên trong commit.

## Đã làm

- Thêm `resources/tree.c/.h`: chụp cây theo thứ tự cha trước con, tối đa 1024 node/64 tầng, trả `TOO_LARGE` khi vượt ngưỡng.
- Bổ sung khóa kiểm quan hệ cha/con và phiên bản checked cho truy vấn BUSY; reservation không cho tạo mục trong cây đang được khóa. Thêm `tests/test_tree.c`.
- Thêm `resource_delete_tree()`: DELETE cây theo thứ tự con trước cha trong transaction, rồi xóa blob trực tiếp sau commit. Dispatcher kiểm quyền mọi node trước khi sửa, trả thông báo rõ khi unlink lỗi sau commit và reset cwd của các phiên đứng trong cây. Hàm `resource_delete()` cũ vẫn phục vụ các caller ngày 4.
- Sửa Makefile để test link theo `pkg-config` và thêm cờ macOS cần cho `mkdtemp`; cập nhật test TCP ngày 4 theo semantics DELETE cây; sửa đoạn DELETE trong `docs/protocol.md`.
- RENAME/MOVE thư mục kiểm quyền toàn cây trước khi đổi metadata. Thêm SEARCH, LIST_SHARED, LIST_PUBLIC theo ID cursor/ACL, đường dẫn logic che cha private và phản hồi TOO_LARGE khi JSON vượt 16 KiB; test TCP xác nhận literal `%`/`_`, trang bị ACL lọc, shared/public và retry limit nhỏ.
- COPY file/thư mục dùng snapshot và read lock cây; blob độc lập được tạo từng khúc 64 KiB, metadata chỉ publish một lần trong transaction. Test TCP kiểm cây có dir rỗng, file 0 byte và binary, hash/key độc lập; sai SHA-256 hoặc trigger INSERT thất bại đều không để cây/blob bản sao dở.
- Test DELETE thêm lỗi unlink sau commit: trả `IO_ERROR` với thông báo metadata đã xóa; sửa use-after-free khi chọn thông báo RESPONSE.
- `db_open()` nay kiểm PRAGMA/lỗi tra bảng users và đọc schema đầy đủ; REGISTER kiểm BEGIN/COMMIT, resource_list/reservation và ACL không coi lỗi SQLite là kết quả rỗng/không xung đột. Listener kiểm nonblocking/FD_SETSIZE, lỗi select trả thất bại; tên resource loại control ASCII. Test mới ép root insert lỗi để chứng minh REGISTER rollback, ép audit insert lỗi nhưng MKDIR vẫn trả OK và tồn tại.
- Test ACL A/B/C dùng fixture chứng minh direct mount, phân biệt r+x/rwx, public read-only, revoke tức thì và owner dưới cha người khác cần x. Nối transfer.h vào dispatcher, writable loop và cleanup trước reset; stub riêng không báo READY/DONE, test coalesced BEGIN/DATA/END và socket tiếp tục PING/LOGOUT.
- Audit ghi actor/resource chính xác cho REGISTER, `INVALID_REQUEST` cho JSON lỗi và cảnh báo stderr khi audit thất bại; không ghi password/payload.
- Đánh dấu ACL tối thiểu hiện có là phần tạm của Hoàng; không dùng ACL cho phép tất cả.

## Phần tạm / phụ thuộc Hoàng

- `server/compat/hoang_transfer_stub.c`: `// TODO(Hoang): temporary stub`, chỉ trả INVALID_STATE cho transfer frame, không sinh READY/DONE; Makefile chọn explicit `TRANSFER_SOURCE`.
- `server/permissions/acl.c`: `// TODO(Hoang): temporary stub`. Logic owner/PRIVATE/SHARED/PUBLIC và ancestor đang chạy thật, nhưng chưa có các lệnh quản lý quyền GET_ACL/GRANT/REVOKE/SET_VISIBILITY.
- Chưa có `transfer.c`, manifest, TCP client/bridge/Web của Hoàng. Hook đã nối và test với stub; cổng real integration chưa đạt. Fixture file ngày 4 dùng blob thật qua test; không được tính là upload/download thật.

## Kiểm chứng hiện tại

- Trên macOS/Darwin, `make -C server clean && make -C server test` pass; sau khi cài `pkgconf` và `cjson` bằng Homebrew: `make -C server test` pass, gồm `test_frame`, `test_stream`, `test_day3`, `test_auth_errors`, `test_tree`, `test_storage`, `test_day4` và 17 Python unit/TCP tests (1 case Linux được skip). Build dùng `-std=c11 -Wall -Wextra`, không có compiler warning trong lần chạy cuối. Log: `/tmp/it4062-test.log` trên máy hiện tại.
- Trên VM Lima Ubuntu 26.10 ARM64, kernel 7.3, GCC 15.3, bản sao working tree: cài đúng dependency README; `make -C server clean && make -C server test` pass 7 binary C và 17 test Python/TCP, không có compiler warning hay Python ResourceWarning. Log `/tmp/it4062-linux-test.log` trong VM.
- Clone sạch commit `07a7971` vào `/home/duyhung.guest/it4062-clone` trong cùng Ubuntu VM (`git status --porcelain` rỗng trước build): `make -C server clean && make -C server test` pass 7 binary C và 15 test Python/TCP, không warning. Log `/tmp/it4062-clone-test.log` trong VM. Đây là commit nhánh tính năng để kiểm khả năng tái lập, chưa phải tag/release.
- Cùng VM: build `-fsanitize=address,undefined -fno-omit-frame-pointer`, chạy cả 7 binary C với `ASAN_OPTIONS=detect_leaks=1`; build server sanitizer và chạy 17 test Python/TCP với `ASAN_OPTIONS=detect_leaks=0`: tất cả pass. Log cuối `/tmp/it4062-asan.log` trong VM. Lượt đầu test C trước đó chạy sai cwd và thất bại do đường dẫn schema tương đối; chạy lại từ thư mục `server/` pass.
- Test TCP mới chứng minh cây có node khác owner bị từ chối, SQL trigger lỗi giữa quá trình xóa làm rollback toàn cây, lần thử sau xóa đủ blob và reset cwd. Test C mới kiểm snapshot quá 1024 node và lỗi tra cứu lock không bị coi là rảnh.
- Bổ sung trigger khóa ngoại deferred ép COMMIT thất bại ở REGISTER/DELETE: cả user/root hoặc cây metadata rollback, blob gốc không bị unlink. Test C `test_auth_errors` ép BEGIN thất bại. DELETE cây có một blob unlink lỗi vẫn dọn blob khác, báo metadata đã xóa, reset cwd; ACL trên node bị xóa cascade khỏi DB.
- Test C kiểm reservation đích từ chối COPY sau khi read lock đã lấy thì khóa nguồn được nhả; khi job mới bắt đầu chưa có metadata đích. Test TCP kiểm cây copy có owner mới, visibility PRIVATE và không sao ACL nguồn. Full suite Linux/sanitizer chạy lại sau các test này.
- COPY blob 16 MiB trên Linux làm `VmHWM` của process server tăng 60–324 KiB trong các lượt đo; buffer xử lý tối đa 64 KiB/lượt. Test C ép hàng đợi RESPONSE đầy sau COMMIT: metadata/blob và đúng một audit OK vẫn còn; `sqlite3_get_autocommit()` xác nhận không giữ transaction xuyên lượt COPY. `test_day4` pass trên Linux sau assert cuối này.
- Harness ghi stderr của server vào file tạm và assert dòng `Audit failed: action=MKDIR code=OK` khi trigger làm audit INSERT lỗi; MKDIR/LIST vẫn thành công. `docs/protocol.md` có ví dụ hook audit cho transfer thật của Hoàng.
- Rà lại query trực tiếp ngày 4: `resource_delete()` giờ phân biệt `SQLITE_DONE` với lỗi `sqlite3_step()` lúc kiểm thư mục rỗng, không diễn giải lỗi DB thành cây rỗng. Full suite macOS/Linux pass lại sau sửa.
- Test C dùng `RLIMIT_FSIZE=0` ép lỗi ghi/đóng temp khi COPY, kiểm không publish metadata và reservation được nhả; blob nguồn là thư mục ép lỗi mở/đọc, cũng không publish. Test Linux giữ >1024 fd để ép listener vượt `FD_SETSIZE`, xác nhận server thoát mã 1 và ghi đúng chẩn đoán. `main.c` đã tách nhánh FD quá giới hạn khỏi `perror` để không in thông báo mơ hồ.
- Ma trận ACL core A/B/C nay thử cùng ID qua CWD/LIST/MKDIR/RENAME/DELETE/MOVE/COPY/SEARCH/LIST_SHARED và kiểm sau revoke; B có `r+x` đọc/copy vào root riêng nhưng không sửa nguồn, C bị từ chối, grant `rwx` mới cho B tạo con. Test Linux/macOS của case này pass. Lệnh GRANT/REVOKE thật vẫn chờ Hoàng.
- Test audit qua restart kiểm REGISTER, LOGIN đúng/sai, profile, CWD/LIST, CRUD, SEARCH/views, COPY conflict/success, stub transfer lỗi, LOGOUT, JSON lỗi: `created_at`, actor, resource, result đúng; COPY OK một lần, không log PING/password. Test này phát hiện LOGIN thành công từng ghi user ID vào `resource_id`; dispatcher đã sửa để auth profile không ghi nhầm resource ID, còn REGISTER vẫn ghi `root_id`. Full suite Linux/macOS pass sau sửa.
- Test C xác nhận COPY từ chối khi cùng socket đang có transfer state, cleanup slot 0 giữ nguyên lock thuộc slot 1. Tín hiệu `SIGUSR1` ngắt vòng `select()` rồi `SIGTERM` dừng server: `run_server_loop()` trả 0 trên macOS và Linux. `test_stream` đã ép `EAGAIN`/partial send; TCP test đóng kết nối kiểm EOF/session/COPY cleanup.
- Test thủ công `python3 tests/manual_copy_large.py --temp-dir /home/duyhung.guest` trên Linux ghi thật và COPY `2,147,483,649` byte: SHA-256 nguồn/đích cùng `8dcf013d2a4b79c44987f7ef5e3751dff887be96fe32332782c135258ae10726`, mỗi blob cấp phát `2,147,491,840` byte (không sparse), COPY 2.82 s, PING RTT 1.11 ms, `VmHWM` server tăng 60 KiB. Log JSON `/tmp/it4062-large-copy.json` trong VM. Lượt đầu dùng `/tmp` tmpfs 2 GiB thất bại khi ghi nguồn; chuyển sang ext4 có 35 GiB trống rồi test pass. Đây là COPY nội bộ, không tính pass T05 transfer hai chiều.
- Race COPY cây 16 MiB với 3 socket: DELETE/RENAME/MOVE/MKDIR trong cây trả BUSY, COPY trùng đích CONFLICT; sau job có thể RENAME nguồn. Lượt Linux cuối đo PING RTT 1.59 ms và LIST RTT 0.46 ms khi COPY đang chạy. Với 30 slot và một slow reader, socket khác LOGIN 70.41 ms, LIST 0.24 ms, PING 0.09 ms. Các số đo là của fixture core, không phải transfer 30 GB.
- Test harness chờ PING sau khi khởi động để tránh mở fixture DB khi server đang chạy schema.
- Test C ngày 4 ngắt client giữa COPY cây, kiểm temp/blob chưa publish, lock và reservation được dọn. Test TCP đóng socket sau 2000 PING ghép gói, server vẫn trả PING ở kết nối sau (`SIGPIPE`).
- `git diff --check` pass.
- Chưa có clean clone commit phát hành, test >2 GiB/30 GB, transfer/Web thật. Checklist ticket chỉ tick từng AC khi có bằng chứng; các AC phụ thuộc Hoàng/30 GB vẫn để `[ ]`.

## Đối chiếu T01–T14 hiện tại

| Case | Trạng thái | Bằng chứng / phần còn thiếu |
|---|---|---|
| T01 | PASS core trên Linux | TCP split/coalesce, frame/stream C test |
| T02 | PASS core trên Linux | 30 slots, slow reader; LOGIN/LIST/PING RTT 70.41/0.24/0.09 ms; COPY race 3 socket |
| T03 | PASS core trên Linux | Auth/profile, duplicate, session reset, rollback và DB restart |
| T04 | NOT RUN | Thiếu upload/download thật của Hoàng; COPY fixture không thay thế |
| T05 | NOT RUN | Thiếu transfer thật, dung lượng 30 GB và đo hai chiều; COPY nội bộ >2 GiB đã pass riêng |
| T06 | NOT RUN | Stub không có transfer state/part để ngắt giữa upload/download |
| T07 | NOT RUN | Chưa có manifest/folder transfer/2 worker; COPY cây nội bộ đã test riêng |
| T08 | PASS core trên Linux | CRUD, root/cycle/trùng, COPY blob/key độc lập, DELETE recursive |
| T09 | NOT RUN | Core BUSY/CONFLICT và cleanup sau EOF đã test bằng fixture; transfer thật chưa có |
| T10 | NOT RUN | A/B/C fixture SQL kiểm direct ID/search/view/revoke; lệnh GRANT/REVOKE thật chưa có |
| T11 | PASS core trên Linux | SEARCH paging, `%`/`_` literal, logical path, ACL filter |
| T12 | NOT RUN | Auth/CRUD/search/COPY/audit lỗi đã test; transfer/ACL command audit chưa có |
| T13 | NOT RUN | Chưa có GUI/bridge thật của Hoàng |
| T14 | PASS | Clone sạch commit nhánh tính năng trên Linux build/test không warning; sanitizer core pass. Chưa tag/release vì gate chung còn mở |

Sơ đồ core và kịch bản vấn đáp có trong `docs/hung-demo.md`. Không có case transfer nào được tính pass bằng stub.

## Còn lại theo DAG

- Feature freeze core: **không có P0 core đã biết còn mở** sau lượt Linux và sanitizer. Lỗi tìm thấy trong lượt test cuối là `ResourceWarning` của fixture SQLite Python 3.14; đã sửa bằng `closing(...)` và retest toàn suite Linux pass sạch. Một lượt sanitizer đầu chạy sai cwd nên không tìm được schema; chạy lại từ `server/` pass. Đây là lỗi harness/lệnh chạy, không phải lỗi server.
- Core ticket 01–11 đã đạt mọi AC trong phạm vi fixture, cùng test Linux; gate transfer/ACL/Web thật vẫn nằm ở ticket 12–14. COPY nội bộ >2 GiB đã chạy, transfer 30 GB chưa có module để chạy.
- Ticket 08–09 còn real sub-gate quản lý ACL và transfer của Hoàng; ticket 12 cần H-ACL, H-TRANSFER, H-FOLDER, H-WEB trước khi chạy T04–T07/T13/30 GB. Owner của các module còn thiếu là Hoàng; Hưng chạy lại integration/core và đo 30 GB sau khi source thật được bàn giao. VM hiện có 36 GiB trống, không đủ chứa source và bản tải 30 GB đồng thời; T05 cần thêm disk thật trước khi chạy.
- `git ls-remote --heads origin` ngày đối chiếu chỉ có `main`, hai nhánh ngày 3–4 của Hưng và `hung_dev`; không có nhánh transfer/ACL/Web của Hoàng để lấy module thật. Đây là bằng chứng thiếu phụ thuộc, không phải bằng chứng tính năng đã pass.
- Ticket 13–14 đã có clone sạch commit nhánh tính năng trên Linux; còn diễn tập hai người và release gate. Không tag/release khi các blocking edge trên chưa đạt. Bảng T01–T14 dùng trạng thái PASS/FAIL/NOT RUN cho case đầy đủ; hiện không có FAIL đã biết, các case real integration chưa chạy được ghi NOT RUN.
