# Luồng core và kịch bản vấn đáp Hưng

## Luồng một request TCP

```mermaid
flowchart LR
  A[recv vào recv_buf] --> B[frame_peek: header TLP 5 byte]
  B --> C[đủ payload mới dispatch]
  C --> D[auth và acl_can]
  D --> E[SQLite / storage / COPY job]
  E --> F[queue RESPONSE trong send_buf]
  F --> G[send theo send_offset; tiếp tục ở lượt select sau]
  C --> H[memmove phần frame còn lại]
  H --> B
```

`frame_peek` phân biệt thiếu byte với header sai. Dispatcher dùng payload khi nó còn ở `recv_buf`; sau đó mới `memmove`. `send()` có thể chỉ gửi một phần: giữ `send_offset`, chờ writable ở `select()` và gửi tiếp. `EAGAIN` chờ lượt sau, `EINTR` thử lại; EOF dọn session/job/lock. `send_buf` cố định nên không nhận thêm khi chỗ trả lời đã đầy.

## Quyền và thao tác cây

```mermaid
flowchart TD
  A[Request ID] --> B[resource_get]
  B --> C[acl_can và quyền x trên cha]
  C --> D[lock / reservation]
  D --> E[snapshot cây có giới hạn]
  E --> F[preflight mọi node]
  F --> G[BEGIN, sửa metadata, COMMIT]
  G --> H[DELETE: unlink blob sau commit]
```

Owner vẫn cần quyền duyệt `x` khi ở dưới cha của người khác. SHARED phải có grant trên resource; PUBLIC chỉ đọc/duyệt. Với DELETE/MOVE/RENAME cây, kiểm mọi node trước khi sửa. DELETE xóa metadata từ con lên cha trong một transaction, rồi xóa blob trực tiếp. Nếu unlink thất bại sau commit, response báo `IO_ERROR` và nói rõ metadata đã xóa; không thể rollback SQLite lúc đó.

## COPY file và thư mục

COPY giữ read lock nguồn và reservation tên đích. Job chụp cây tối đa 1024 node/64 tầng, đọc/ghi tối đa 64 KiB mỗi lượt `select()`, và kiểm size/SHA-256 từng file. Blob đích có `storage_key` riêng. Chỉ khi mọi blob hoàn tất mới INSERT toàn bộ metadata cha trước con trong một transaction. Nếu lỗi hoặc client ngắt trước COMMIT, cleanup xóa temp/blob mới và thả lock/reservation. Client nhận một RESPONSE cuối, không nhận success sớm.

## Diễn tập hai người

1. Trên Linux/WSL, build từ clone sạch và chạy `make -C server test`; ghi SHA, OS, lệnh và log vào báo cáo.
2. Hưng trình bày frame split/coalesce và partial send với test T01; mở 3 socket, giữ slow reader và đo PING/LIST trong khi COPY cây để trình bày T02/T09.
3. Tạo A/B/C: A sở hữu file, B có grant đọc hoặc rwx, C không có grant; thử truy cập ID trực tiếp, SEARCH, LIST_SHARED, revoke và PUBLIC. Fixture SQLite chỉ chứng minh core ACL; khi Hoàng có lệnh GRANT/REVOKE thật phải chạy lại qua TCP.
4. Demo DELETE/COPY cây có thư mục rỗng và file nhị phân, thử cycle/root/trùng tên/BUSY, sau đó kiểm metadata/blob và audit. Giải thích transaction và giới hạn lỗi unlink sau commit.
5. Hoàng demo upload/download file và folder, manifest, hai worker, ngắt kết nối, GUI hai browser. Nếu module chưa có, ghi `NOT RUN` và người phụ trách trong report; stub trả `INVALID_STATE` không phải bằng chứng transfer.
6. Với file >2 GiB/30 GB, ghi dung lượng đĩa thật, kích thước, SHA-256 hai chiều, RSS, thời gian và RTT khi truyền. Không dùng file sparse để tuyên bố pass T05.

Các bước 5–6 là cổng nghiệm thu chung, chưa được chứng minh bằng core fixture.
