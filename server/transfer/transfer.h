#ifndef TRANSFER_H
#define TRANSFER_H
#include "../net/client.h"
#include "../protocol/frame.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Xử lý `UPLOAD_BEGIN {parent_id?, name, size}`: kiểm quyền, giữ tên, mở tệp tạm `.part`.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (được gán `c->transfer` khi thành công).
 * @param[in]     args  JSON tham số chứa `parent_id?`, `name`, `size`.
 * @param[out]    data  Nhận `{state:"READY"}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, FORBIDDEN, NOT_FOUND, CONFLICT, BUSY, IO_ERROR.
 */
Result handle_upload_begin(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý `DOWNLOAD_BEGIN {id}`: kiểm quyền đọc, giữ `LOCK_READ` và mở blob vật lý.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (được gán `c->transfer` khi thành công).
 * @param[in]     args  JSON tham số chứa `id`.
 * @param[out]    data  Nhận `{state:"READY", name, size, sha256}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY hoặc IO_ERROR.
 */
Result handle_download_begin(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý `CANCEL {}`: hủy lượt truyền đang chạy, dọn tệp tạm/khóa nhưng vẫn giữ kết nối.
 *
 * @param[in,out] c  Kết nối client đang truyền file.
 * @return RESULT_OK khi hủy xong; UNAUTHENTICATED nếu chưa login; INVALID_STATE nếu không truyền.
 */
Result handle_cancel(Client *c);

/**
 * @brief Tiếp nhận frame `FILE_DATA` hoặc `FILE_END` của phiên upload đang hoạt động trên `c`.
 *
 * @param[in,out] c  Kết nối client gửi frame dữ liệu.
 * @param[in]     f  Frame mượn vùng nhớ từ `c->recv_buf`.
 * @return 0 nếu xử lý an toàn và giữ kết nối; -1 nếu hàng đợi gửi lỗi cần đóng socket.
 */
int transfer_on_frame(Client *c, const Frame *f);

/**
 * @brief Cho vòng lặp `select()` biết client `c` có đang download và cần theo dõi `writefds` không.
 *
 * @param[in] c  Kết nối client cần kiểm tra.
 * @return 1 nếu đang download; 0 nếu rảnh hoặc đang upload.
 */
int transfer_wants_writable(const Client *c);

/**
 * @brief Đọc tối đa 1 khúc `DATA_MAX` (64 KiB) từ đĩa xếp vào `send_buf` (hoặc gửi `FILE_END`).
 *
 * @param[in,out] c  Kết nối client đang download và `send_buf` còn đủ chỗ cho 1 frame dữ liệu.
 * @return 0 nếu xếp frame thành công; -1 nếu xếp vào `send_buf` thất bại cần đóng socket.
 */
int transfer_on_writable(Client *c);

/**
 * @brief Hủy lượt truyền dang dở (khi `CANCEL`, `LOGOUT` hoặc đứt mạng): ghi audit lỗi rồi dọn.
 *
 * @param[in,out] c  Kết nối client cần hủy truyền file.
 */
void transfer_abort(Client *c);

/**
 * @brief Đóng `FILE*`, giải phóng SHA-256, xóa tệp tạm `.part`, nhả đặt chỗ/khóa và `free`.
 *
 * @param[in,out] c  Kết nối client cần dọn `c->transfer` (an toàn khi `c->transfer == NULL`).
 */
void transfer_cleanup(Client *c);
#endif
