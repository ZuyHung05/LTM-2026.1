# Hưng — đặc tả phần còn lại ngày 5–10

Ngày đối chiếu: 12/12/2026. Đây là thiết kế đã chốt trước khi code; tiến độ triển khai và bằng chứng test cập nhật ở `REPORT_HUNG_DAYS5_10.md` cùng checklist `.scratch/issues/`. Các đoạn dưới ghi baseline lúc lập spec, không mô tả trạng thái code hiện tại.

## 1. Nguồn sự thật và baseline

- Quy tắc áp dụng: `AGENTS.md` trong working tree (đang được người dùng sửa, giữ nguyên), tương ứng nội dung người dùng cung cấp. Khi tài liệu cũ mâu thuẫn, dùng quy tắc này.
- Đã rà soát kế hoạch gốc `IT4062_Nhom6_File_Server_Plan_10_ngay.md` (mục 0–14, đặc biệt phân công mục 1, contract mục 4–9, lịch mục 11 và T01–T14 mục 12); các tài liệu bổ trợ `docs/day1-plan.md`, `docs/DAY2_HUNG.md`, `docs/architecture.md`, `docs/giai-thich-ngay-1.md` đến `giai-thich-ngay-4.md`, `docs/protocol.md`, `README.md`.
- Chỉ có một kế hoạch 10 ngày trong repo; các tài liệu ngày 1–4 là ghi chú giải thích, không phải bằng chứng runtime. `docs/` bị ignore, riêng `docs/protocol.md` đã tracked; ghi chú local không bảo đảm có ở clone sạch.
- `main`, `origin/main` local và HEAD nhánh `feat/hung-days-5-to-10` cùng SHA `010157f`. Không fetch, không khẳng định remote hiện tại ngoài ref local. `git diff main -- server tests README.md docs/protocol.md` rỗng; do đó source đọc tại working tree đúng baseline main. Thay đổi có sẵn duy nhất tracked là `AGENTS.md`.
- Lịch sử: `cfce369` nền ngày 1; `b0a3102` SQLite/auth ngày 2, các commit `38374fa`, `a99aff7`, `872860d`, `dd0af1e` làm rõ code; `c3cd7dc` ngày 3, merge `955195a`; `256cbd5` ngày 4, merge `b931dfa`; `359ab46` và `010157f` đơn giản hóa ngày 1–4. Commit mới ngày 12 **không có nghĩa đã làm đến ngày 10**.

### Mức hoàn thành chính xác của 4 ngày đầu

| Ngày | Phần Hưng thực sự có trên main | Bằng chứng code/test | Chưa đủ để nghiệm thu |
|---|---|---|---|
| 1 | Socket/select non-blocking, 30 slot, TLP 5 byte, header contract/schema/Makefile; PING/parser/queue làm sớm | `main.c`, `io/io_multiplexing.c`, `protocol/frame.c`, `net/{client,stream}.c`; `test_frame.c`, `test_stream.c`, TCP test trong `test_day1.py` | Chưa có bằng chứng clone/build Linux và 2 client TCP trong lần rà soát này; `main.c` bỏ qua kết quả nonblocking của listener |
| 2 | DB runtime, foreign_keys, schema khi chưa có users; PBKDF2-SHA256 salt 16/hash 32 byte/600000 vòng; REGISTER user+root trong BEGIN/COMMIT, LOGIN/LOGOUT/profile, reset socket | `database/db.c`, `auth/*.c`, `command.c`; schema test, các test auth/session/restart TCP | BEGIN/COMMIT REGISTER chưa kiểm return; PRAGMA và lỗi lookup schema còn cần xử lý; test tồn tại không đồng nghĩa đã chạy Linux |
| 3 | Resource model/root, LIST/CWD/MKDIR/RENAME; storage temp/blob; lock/reservation mảng 64; ACL tối thiểu thật đã link | `resources/*`, `permissions/acl.c`, `test_day3.c`, `test_storage.c`, TCP resource/paging | Chưa có upload thật; LIST chưa có permissions, chưa có Shared/Public view; ACL mới có fixture chứ chưa có lệnh quản lý quyền |
| 4 | DELETE file/dir rỗng, MOVE dir/file giữ ID/blob và chặn cycle/root/busy; COPY FILE theo 64 KiB/lượt, key mới, hash/size; audit lệnh và copy disconnect | `copy/copy.c`, `resource.c`, `command.c`, `utils/audit.c`, `test_day4.c`, TCP ngày 4 | Chưa recursive DELETE/COPY; chưa download thật/>2 GiB; một số lỗi file/DB bị bỏ qua; audit chưa đủ mọi hành động/tích hợp |

**Kết luận:** phạm vi chức năng Hưng ngày 1–4 đã có phần lớn source và test, nhưng không thể đánh dấu hoàn tất nghiệm thu; còn lỗi bắt buộc và bằng chứng Linux/TCP thiếu. Cổng cuối ngày 3–4 của cả nhóm còn phụ thuộc upload/download Hoàng chưa có.

Kiểm chứng mới trong lần rà soát này (macOS/Darwin): biên dịch độc lập frame và stream với `-std=c11 -Wall -Wextra` không warning, chạy cả hai exit 0; `python3 -B -m unittest discover -s tests -p test_schema.py -v` pass 1 test. Binary thử nằm trong thư mục tạm ngoài repo. `make -C server -n test` báo `pkg-config: Command not found`; đây chỉ là dry-run, **không phải build/test server**. README ghi test C resource/storage/ngày 4 từng pass trên Mac; chưa tái chạy các test đó lần này. Không có bằng chứng transfer 30 GB.

### Sai lệch tài liệu và khoản cần sửa (đã thấy trong source, chưa sửa)

- Protocol vẫn ghi LIST max 100, code max 50. DELETE thực tế trả `{id}`, xóa SQL rồi unlink; không còn trash/cleanup_pending/recovery. `resource_valid_name` chưa chặn control như protocol nói. Những mô tả user_version/CRYPTO_memcmp/cleanse/NUL parser trong ghi chú ngày 2 đã cũ.
- `auth_register()` không kiểm BEGIN/COMMIT; `db_open()` bỏ qua lỗi PRAGMA và phân biệt lỗi kiểm bảng. Giữ cách kiểm bảng users, không thêm schema version.
- `resource_list()`, kiểm tồn tại/reserve và ACL lookup cần phân biệt SQLITE_DONE với lỗi step; `lock_busy_tree`/`reservation_busy_tree` bỏ qua lỗi tra ancestor. Không được diễn giải lỗi DB thành “không bận/không có con”.
- COPY chưa kiểm `ferror`/kết quả `fclose`; DELETE bỏ qua lỗi unlink. Sửa theo mục 4 bên dưới, không khôi phục trash.
- Audit hiện bỏ qua return `audit_log`; REGISTER lấy data.id (user ID) làm resource ID, actor vẫn 0; cần log actor=user mới, resource=root_id. Payload JSON không parse được chưa ghi audit. Chưa có SEARCH/ACL/transfer log thật.
- Không có `transfer.c`, manifest, TCP client dùng chung hay Web. `Client.transfer` và `transfer.h` chỉ là contract; dispatcher DATA/END trả INVALID_STATE, không gọi transfer hooks.

## 2. Phân công ngày 5–10 và giới hạn

| Ngày | Hưng cần làm | Ticket |
|---|---|---|
| 5 | Chốt baseline/fixture; traversal toàn cây; DELETE đệ quy; COPY thư mục; paging SEARCH, LIST_SHARED/PUBLIC; hoàn thiện log | 01–07 |
| 6 | Áp ACL mọi đường truy cập, transaction/rollback và lỗi DB/file; bàn giao API cho Web/transfer, sửa phần tích hợp phía core | 08–09 |
| 7 | Multi-client/split/coalesce/slow reader/malformed; sửa core, feature freeze | 10 |
| 8 | Race/ACL/cycle/log; hỗ trợ đo 30 GB, sửa P0 và chạy lại case lỗi | 11–12 |
| 9 | README/protocol/sơ đồ/test report; clean build Linux, diễn tập 2 người | 13 |
| 10 | Regression, đối chiếu req, đóng gói/release; ghi rõ phần chưa đạt, không thêm tính năng | 14 |

Hưng không nhận làm GUI, bridge, engine upload/download, manifest truyền thư mục hay quản lý ACL đầy đủ thay Hoàng. COPY folder nội bộ khác folder transfer. Hưng sở hữu tài nguyên, socket lifecycle, hooks và test integration phía core. Không thêm thread pool C, auth mới, ORM, linked list, crash recovery, trash, whitelist audit, parser JSON tự viết. Comment C tiếng Việt: 1–3 dòng đầu hàm và các bước lớn. Dùng trực tiếp POSIX, SQLite, OpenSSL EVP, cJSON. Giữ chữ ký header cũ; bổ sung API nhỏ khi thật cần, ghi `docs/protocol.md` và cập nhật caller/test trong cùng ticket.

## 3. Quyết định xử lý phụ thuộc Hoàng

Mọi phần tạm viết ở giai đoạn triển khai phải có **đúng marker** `// TODO(Hoang): temporary stub` ở đầu file/khối C. Với Python dùng `# // TODO(Hoang): temporary stub` (giữ nguyên chuỗi nhận diện, đúng cú pháp). Ghi mục đích, giới hạn, file thật sẽ thay. Không tạo file tạm trong bước viết spec này.

| Phụ thuộc | Hiện tại | Phương án đã chọn để Hưng chạy độc lập | Thay thế và cổng thật |
|---|---|---|---|
| `acl_can(user,id,Action)` | Đã có implementation tối thiểu thật `permissions/acl.c` | Tận dụng code hiện tại, đánh dấu block hiện hữu là tạm cho Hoàng; không dựng acl luôn OK. A/B/C và visibility/acl tạo trong DB fixture test | Hoàng thay implementation cùng chữ ký; chạy lại ma trận quyền. Không link 2 định nghĩa acl_can |
| Seed A/B/C, blob/file metadata | Chưa có seed bàn giao; test ngày 4 đã tạo blob thật | Tách `tests/support/hoang_fixture.c` (hoặc Python tương ứng), tạo DB/storage tạm; user qua auth/PBKDF2, blob qua storage API, size/hash thật; ACL SQL chỉ trong fixture | Test integration đổi sang REGISTER/GRANT/UPLOAD thật khi có. Không cho bridge truy cập SQLite |
| Download đang giữ lock, upload reserve tên | Transfer chưa implement | Harness C dùng `lock_acquire`, `resource_reserve_name`, giữ lock qua nhiều lượt copy_step rồi release/cleanup; kiểm BUSY/CONFLICT thật của Hưng | Chạy lại với download/upload TCP thật. Harness không chứng minh T04–T07/30 GB |
| Ba hàm `transfer.h` | Chỉ có header | Khi nối hook ở ticket 09, thêm `server/compat/hoang_transfer_stub.c`: on_frame trả INVALID_STATE bằng queue chuẩn; on_writable không sinh dữ liệu; cleanup no-op vì stub luôn để transfer NULL | Makefile chọn rõ một source stub hoặc `transfer/transfer.c`, không weak symbol/tự dò fallback im lặng. Stub không trả READY/DONE; real transfer là cổng nghiệm thu riêng |
| TCP client và Web | Chưa có | Tái dùng Python TLP helper trong `tests/test_day1.py`; nếu cần tách helper đặt `tests/support/hoang_tcp_stub.py`, sendall/read_exact + JSON thật, không mock response thành công | Hoàng thay client/bridge, Hưng giữ socket tests. GUI T13 vẫn blocked tới khi có Web thật |
| Manifest/folder transfer | Chưa có | Dùng fixture cây 3 tầng, dir rỗng, file 0 byte/binary/Unicode để test recursive CRUD/COPY; không viết manifest protocol thay Hoàng | Đối chiếu lại cây upload/download thật T07 khi Hoàng bàn giao |

Không ticket phát triển core nào phải chờ Hoàng để bắt đầu. **Nghiệm thu tích hợp thật** vẫn có blocking edges ngoài repo: H-ACL (module/lệnh quyền thật), H-TRANSFER (upload/download + cleanup), H-FOLDER (manifest + 2 worker), H-WEB (bridge/UI). Không xóa các cạnh này bằng mock hoặc đánh dấu pass giả.

## 4. Thiết kế kỹ thuật chốt

### 4.1. ACL và quyền hiển thị

Giữ `acl_can` làm điểm kiểm duy nhất; PERM_R=4/W=2/X=1. Owner vẫn cần x trên cha nếu ở cây người khác. PRIVATE không hiệu lực ACL cũ; SHARED phải có grant; PUBLIC chỉ read, dir read+x. Không kế thừa ACL. Direct share/public do server xác minh được làm mount như code hiện tại; không yêu cầu x trên cha private ngoài mount. Đây là ngoại lệ có chủ đích trong kế hoạch, không phải cho client tự chọn ancestor để bypass.

- LIST: r+x ở DIR, child FILE cần r, DIR cần x (giữ hành vi hiện tại). SEARCH/views: FILE r; DIR r+x để kết quả có thể mở được. Chỉ bỏ qua FORBIDDEN; lỗi DB phải báo IO_ERROR.
- MKDIR/upload/create: w+x cha. RENAME/DELETE/MOVE: owner nguồn + w+x cha; MOVE thêm w+x đích. Root không đổi tên/xóa/move.
- DELETE toàn cây kiểm owner từng node + quyền xóa entry ở từng cha **trước** mutation. MOVE/RENAME cây giữ blob/ID con; kiểm quyền duyệt các DIR và owner/quyền sửa của các node trong subtree theo chính sách bảo thủ, tránh đổi vị trí cây chứa tài nguyên không được phép sửa. COPY kiểm r từng FILE, r+x từng DIR, w+x đích; không âm thầm bỏ node bị cấm.
- Response có `permissions` là bitmask r/w/x hiệu lực cho node qua cùng luật ACL; không suy luận “có w thì được DELETE”. UI cần áp owner và quyền cha; server luôn kiểm lại. Có thể thêm helper nội bộ ACL lấy bit, giữ chữ ký acl_can.
- Path chỉ gồm đoạn từ mount hợp lệ đến resource; direct shared file hiển thị `/name`, không leak cha private. Owner dùng path từ root của mình. Không trả storage_key/đường dẫn ổ đĩa.

### 4.2. Duyệt cây và bảo vệ job

Bổ sung helper riêng `resources/tree.c/.h`, không đổi `resource_get/list/is_descendant`. Snapshot DFS cha trước con bằng mảng tối đa 1024 entry/job, stack tối đa 64 tầng. Entry giữ Resource và chỉ số cha; không linked list. Dùng một vùng job cố định theo slot hoặc một allocation có kích thước cố định như CopyJob hiện hữu; không malloc từng entry. Vượt giới hạn trả TOO_LARGE **trước mutation**; giới hạn cây được công bố, không giảm số byte file.

RENAME/MOVE metadata không copy từng blob. DELETE duyệt ngược snapshot để con trước cha. Snapshot bounded đủ cho bài tập, không thêm scheduler cho metadata. Đo độ trễ trên cây giới hạn; COPY bytes luôn chia lượt.

Lock hiện tại chỉ conflict cùng ID: **chỉ khóa root chưa bảo vệ con**. Ticket 02 phải bổ sung kiểm ancestor/subtree cho thao tác sửa và reserve: lock đọc trên root nguồn chặn mọi mutation trong subtree (kể cả MKDIR/upload thêm con), vẫn cho nhiều reader. Mutation cha chứa node đang khóa vẫn BUSY như hiện tại. Dùng helper kiểm lock trên đường ancestor; lỗi DB trả lỗi/chặn, không xem như unlocked. Có thể bổ sung hàm Result + out-busy trong locks.h, giữ wrapper cũ cho caller cũ. Dùng cùng helper cho create/reservation để transfer thật cũng tuân thủ.

COPY giữ read lock root nguồn và reservation `(dest_parent_id, source.name)` suốt job. Reservation bảo vệ việc xóa/move đích qua `reservation_busy_tree`. Không khóa mỗi file con (mảng 64 không đủ cây 1024). Thu hồi mọi khóa/reserve khi lỗi/EOF/logout; nguồn không được thay đổi giữa snapshot và publish. READ lock cây và WRITE lock descendant phải xung đột; READ/READ vẫn được phép. Không thêm mutex vì một event loop.

### 4.3. DELETE đệ quy và transaction

Giữ request DELETE `{id}`; DIR có con giờ xóa đệ quy, không thêm force/recursive flag. Sau preflight quyền/busy/root và snapshot, BEGIN; xóa metadata con trước cha bằng prepared statements, COMMIT. Lỗi BEGIN/step/COMMIT → ROLLBACK, không unlink blob nào. Không gọi helper DELETE cũ vốn unlink ngay bên trong transaction; tách phần SQL nhỏ để tái sử dụng.

Sau COMMIT gọi thẳng `storage_remove_blob` cho từng file, tiếp tục dọn các file còn lại nếu một unlink lỗi. Reset cwd của mọi phiên có cwd thuộc snapshot về root riêng ngay sau metadata commit, kể cả unlink lỗi. Bình thường trả `{id}`. Nếu unlink lỗi trả IO_ERROR và message cố định “metadata đã xóa; lỗi xóa blob”; audit ghi trạng thái này. Không giả vờ rollback dữ liệu đã commit, không trash/cleanup_pending/recovery. ENOENT coi blob đã vắng, ghi chẩn đoán nếu cần. Đây là giới hạn DB/filesystem có chủ đích theo AGENTS.

### 4.4. COPY file/thư mục

Giữ `copy_start/step/cleanup`, một job/socket; FILE dùng luồng cũ, DIR mở rộng bằng snapshot và index. Cấm COPY DIR vào self/descendant qua `resource_is_descendant`; COPY vào cha đang có tên nguồn trả CONFLICT. Root có thể COPY nếu đích hợp lệ/quyền đủ (chỉ rename/delete/move root bị cấm).

1. Kiểm cả cây/đích/giới hạn, lấy read lock nguồn và reserve tên đích. Chụp snapshot trước khi ghi.
2. Với từng FILE: storage_make_temp → mỗi lượt tối đa 64 KiB → EVP_SHA256; check fread/fwrite/ferror, fclose, tổng byte và hash. Sinh key mới, rename temp sang blob. Danh sách key mới thuộc job để cleanup. DIR rỗng vẫn có entry. Chỉ một file mở để copy tại một thời điểm.
3. Chưa insert cây đích vào resources trong lúc copy bytes: LIST/SEARCH không thấy cây dở. Khi mọi blob đạt, BEGIN ngắn; insert DIR/FILE cha trước con, map old index → new ID, owner=người copy, PRIVATE, không copy ACL; COMMIT. Không giữ transaction qua các vòng select. Không dùng resource_commit_upload cho từng file nếu nó đòi reservation riêng; thêm helper insert metadata nội bộ dùng trong publish transaction.
4. Chỉ sau commit trả một RESPONSE `{id: new_root_id}` và một audit cuối. Lỗi trước commit/EOF → rollback nếu cần, xóa toàn bộ blob/temp mới, nhả lock/reserve; giữ nguồn nguyên vẹn. Lỗi cleanup được báo stderr/audit, không thêm cơ chế phục hồi crash. Sau commit, lỗi gửi response không được xóa bản copy đã thành công.

Các lượt chỉ xử lý tối đa một chunk hoặc một bước file. Giữ loop select và backpressure; không enqueue response thành công nếu quá queue, không thực thi command sau COPY trước khi kết thúc. Directory metadata bounded; disk I/O vẫn blocking từng chunk, không tuyên bố non-blocking filesystem.

### 4.5. SEARCH và Shared/Public list

Bổ sung module `resources/search.c/.h` nhỏ, SELECT bind và callback giống resource_list; không rewrite dispatcher. Ba nhánh command độc lập:

| Lệnh | Input | Candidate SQL và output |
|---|---|---|
| SEARCH | query string 1–255 byte, limit mặc định 20/max 50, after_id mặc định 0 | name LIKE pattern, id > cursor ORDER BY id; tất cả owner nhưng lọc ACL |
| LIST_SHARED | limit/after_id như trên | SHARED, owner != current user, có acl của user; tiếp tục kiểm quyền |
| LIST_PUBLIC | limit/after_id như trên | PUBLIC, gồm cả của mình; tiếp tục kiểm quyền |

SEARCH tìm substring literal: escape `\\`, `%`, `_` trước bind `%query%`, SQL `LIKE ? ESCAPE '\'`; không ghép query SQL. Không hứa Unicode case folding. Không trả root các tài khoản trong search/views. My Files dùng LIST(root_id) hiện hữu.

`data.items`: id, parent_id (0 nếu ngoài mount), name, kind, size, visibility, owner_id, owner (username), logical_path, permissions. `next_after_id`: ID cuối **đã xét**, null khi hết. SELECT LIMIT limit+1 trước lọc ACL, xử lý tối đa limit candidate; dòng lookahead không tiêu thụ cursor. Trang có thể ít mục/rỗng nhưng cursor vẫn tiến; client tiếp tục đến null, không dùng items.length để kết luận hết. Không scan vô hạn để lấp đầy trang.

Tên max 255 byte; path hiển thị max 1024 byte, quá dài trả TOO_LARGE chứ không cắt sai path. LIST hiện hữu giữ default/max 50 và thêm permissions. Serialize **một lần cả response**; nếu >16384 byte trả TOO_LARGE (yêu cầu limit nhỏ hơn, cursor giữ nguyên), không ngắt socket và không serialize thử từng item. Test tên escape/Unicode/path dài: cap 50 không tự bảo đảm fit 16 KiB. Thay đổi contract ghi vào protocol; không đổi TLP header/buffer.

### 4.6. Audit và lỗi

Dùng `audit_log` hiện hữu, chỉ bỏ PING. Log một kết quả cuối/action: auth/profile, CWD/LIST, CRUD, search/views; copy async/disconnect không trùng log. Actor chụp trước logout; REGISTER thành công lấy user/root mới; login fail user NULL. Resource là resource ID, không dùng user ID làm resource ID. Request lỗi có cmd đọc được log cmd+code; JSON hỏng dùng action `INVALID_REQUEST`, không lưu raw payload. Unknown command vẫn log, không whitelist.

Transfer/ACL/manifest: chuẩn bị hook kết quả cuối, Hoàng gọi audit ở chỗ completion/error; không log FILE_DATA từng chunk, không READY thành success cuối. Khi dùng stub, log INVALID_STATE, không log DONE. Audit lỗi in stderr bằng metadata gọn; không đổi kết quả nghiệp vụ đã commit. Password/hash/salt/token/raw args/file bytes không vào log. Không tạo audit GUI riêng.

Check return SQLite prepare/bind/step/finalize khi có lỗi liên quan; BEGIN/COMMIT/ROLLBACK, PRAGMA, file open/read/write/close/rename/unlink. Bản đơn giản vẫn phải báo IO_ERROR chính xác. Không thêm parser NUL/CRYPTO_memcmp/cleanse/valid_key/user_version. Những sửa nền ngày 1–4 chỉ xử lý lỗi ảnh hưởng req đã đăng ký, không refactor rộng.

### 4.7. Hooks transfer và lifecycle

Giữ nguyên ba chữ ký transfer.h. Dispatcher route BEGIN/DATA/END sang transfer khi được hỗ trợ; không chặn DATA đang upload như control COPY. Event loop gọi writable theo socket/capacity, sinh tối đa một chunk; chỉ watch write khi có dữ liệu cần gửi hoặc download thật đang tiến triển. Cleanup trước reset client, release lock sau cleanup; stub không sở hữu state. LOGOUT với transfer active: cleanup rồi reset session; COPY socket vẫn tuần tự, EOF hủy ngay. Frame mượn phải dùng trước memmove. Test hook với stub trước, real module thay source sau; phối hợp Hoàng bổ sung trạng thái cần thiết trong Client/transfer contract nếu real download cần cờ scheduling, ghi rõ protocol/test cùng lúc, không dùng void* bridge hay đổi wire tùy tiện.

## 5. Kiểm chứng và bằng chứng

- Mọi ticket code: build Linux/WSL `make -C server clean` rồi `make -C server test`, `-std=c11 -Wall -Wextra`, không warning; Mac chỉ kiểm nhanh. Chạy test trực tiếp liên quan trong quá trình làm, suite đầy đủ ở các cổng tích hợp. Nếu thiếu môi trường ghi BLOCKED, không ghi PASS.
- T01–T03: split header từng byte, coalesce >16 frames để kiểm frame trong RAM, partial send/EAGAIN, 3–10 client + slow reader, 30 slot/reuse, EOF giữa frame, session logout/restart/auth. Đo RTT PING/LIST khi PBKDF2/COPY chạy; không tự thêm worker auth.
- T08/T11: cây 3 tầng có empty dir, file 0 byte/binary NUL/CRLF/Unicode; copy so sánh manifest logic và từng hash/blob key độc lập; root/cycle/name conflict; paging có nhiều candidate bị ACL lọc, path che ancestor; rollback fail giữa cây.
- T09/T10/T12: A owner/B r hoặc rwx/C deny; direct ID so với LIST/search; ancestor x, mount direct share; nhiều socket cùng user; lock/reserve và disconnect; audit đúng 1 kết quả cuối, không secret. Fault injection bằng fixture SQL trigger/DB lock/quyền thư mục tạm hoặc wrapper test ngắn, không framework injection production.
- T04–T07/T13: Hoàng chủ trì, Hưng tích hợp/đo core; chỉ đánh pass với module thật. Không dùng fixture thay transfer.
- T05: chuẩn bị Linux đủ dung lượng (>90 GB cộng overhead nếu giữ nguồn/server/download), truyền file thật ít nhất 30,000,000,000 byte cả hai chiều (>2 GiB trước), hash/size nguồn và đích, bytes/time/throughput, peak RSS server+bridge, RTT LIST/SEARCH khi truyền; không sparse/metadata-only. Chưa đủ disk/module/máy ghi NOT RUN và lý do. Hưng hỗ trợ phép đo, không tự viết transfer engine.
- T14: clone sạch, build/test theo README; sanitizer case nhỏ nếu môi trường hỗ trợ. Không coi file local bị ignore là đầu vào build cần thiết.

Báo cáo mỗi case: commit + OS/toolchain, lệnh, fixture/seed, kỳ vọng, thực tế, exit code, đường dẫn log, PASS/FAIL/BLOCKED/NOT RUN, người phụ trách. Sau fix chạy lại case thất bại và các case bị ảnh hưởng. Ngày 10 chỉ chốt phiên bản đã kiểm, không tự tag/push trong bước tài liệu này.

## 6. DAG và cổng hoàn thành

Ticket được đánh số theo một thứ tự topo hợp lệ; số thứ tự không bắt buộc làm tuần tự khi không có cạnh. Các cạnh trực tiếp ghi trong từng ticket là nguồn điều phối. Xem [issues/README.md](issues/README.md).

Hoàn thành core Hưng: 01–11 pass (09 có thể ở chế độ stub nhưng phải ghi rõ). Hoàn thành tích hợp/đóng gói chính thức: 09 real + 12–14, kèm H-ACL/H-TRANSFER/H-FOLDER/H-WEB và bằng chứng Linux/30 GB. Nếu còn blocker vẫn có thể viết báo cáo trung thực; không đánh checkbox nghiệm thu hoặc tuyên bố release đạt toàn bộ req.
