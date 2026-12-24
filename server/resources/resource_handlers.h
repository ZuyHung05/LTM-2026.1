#ifndef RESOURCE_HANDLERS_H
#define RESOURCE_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Tính bitmask quyền hiệu lực (`PERM_R`/`PERM_W`/`PERM_X`) của user trên tài nguyên.
 *
 * Dùng chung cho cả LIST và SEARCH để đảm bảo quyền hiển thị nhất quán với `acl_can()`.
 *
 * @param[in]  user_id      ID người dùng đang truy vấn.
 * @param[in]  item         Metadata tài nguyên cần kiểm tra.
 * @param[out] permissions  Con trỏ nhận bitmask quyền (0..7), thuộc caller.
 * @return RESULT_OK nếu tính xong; mã lỗi SQLite/resource nếu `acl_can()` lỗi hệ thống.
 */
Result resource_permissions(int64_t user_id, const Resource *item, int *permissions);

/**
 * @brief Xử lý lệnh CWD đổi thư mục làm việc hiện tại của kết nối.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (cập nhật `c->cwd_id`).
 * @param[in]     args  JSON chứa `id` thư mục đích.
 * @param[out]    data  Nhận `{cwd_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_cwd(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh LIST liệt kê mục con có phân trang và lọc theo ACL.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `parent_id?`, `limit?`, `after_id?`.
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_list(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh MKDIR tạo thư mục con mới.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `parent_id?` và `name`.
 * @param[out] data  Nhận `{id}` thư mục vừa tạo (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh RENAME đổi tên file hoặc thư mục trong metadata SQLite.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` và `name` mới.
 * @param[out] data  Nhận `{id, name}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_rename(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh DELETE xóa file hoặc xóa đệ quy cả cây thư mục.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` tài nguyên cần xóa.
 * @param[out] data  Nhận `{id}` khi xóa thành công (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_delete(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh MOVE di chuyển file hoặc thư mục sang cha mới.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` nguồn và `dest_parent_id`.
 * @param[out] data  Nhận `{id, parent_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_move(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh COPY khởi tạo CopyJob chạy từng khúc 64 KiB trong event loop.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (gán `c->copy_job` nếu khởi tạo thành công).
 * @param[in]     args  JSON chứa `id` nguồn và `dest_parent_id`.
 * @param[out]    data  Không gán dữ liệu vì RESPONSE chỉ gửi khi COPY hoàn tất.
 * @return RESULT_OK nếu đã bắt đầu job; hoặc mã lỗi khi kiểm tra đầu vào/quyền/khóa thất bại.
 */
Result handle_copy(Client *c, const cJSON *args, cJSON **data);

const char *visibility_name(Visibility v);
cJSON *resource_json(const Resource *item, int permissions);

#endif
