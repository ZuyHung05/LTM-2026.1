#ifndef ACL_H
#define ACL_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Kiểm tra người dùng `user_id` có được thực hiện `action` trên `resource_id` không.
 *
 * Xét chủ sở hữu, chế độ `PRIVATE`/`SHARED`/`PUBLIC`, bảng `acl` và quyền duyệt `x` trên các
 * thư mục cha (dừng tại điểm được người khác chia sẻ trực tiếp hoặc thư mục `root`).
 *
 * @param[in] user_id      ID người dùng thực hiện thao tác.
 * @param[in] resource_id  ID file hoặc thư mục đích cần kiểm tra.
 * @param[in] action       Hành động nghiệp vụ cần xin phép.
 * @return RESULT_OK nếu đủ quyền; FORBIDDEN nếu từ chối; NOT_FOUND hoặc IO_ERROR.
 */
Result acl_can(int64_t user_id, int64_t resource_id, Action action);

/**
 * @brief Xử lý lệnh `GET_ACL {id}`: lấy chế độ hiển thị và danh sách quyền đã cấp trên mục.
 *
 * Chỉ chủ sở hữu mới được xem (cấm trên thư mục `root`).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON tham số chứa `id`.
 * @param[out] data  Nhận `{id, visibility, entries:[{username, permissions}]}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh `SET_VISIBILITY {id, visibility, recursive?}`: đổi chế độ chia sẻ.
 *
 * Chuyển về `PRIVATE` sẽ xóa toàn bộ dòng ACL của mục đó; `recursive: true` áp dụng cho cả cây
 * thuộc chủ sở hữu trong một transaction SQLite.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON tham số chứa `id`, `visibility` và tùy chọn `recursive`.
 * @param[out] data  Nhận `{id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh `GRANT {id, username, permissions, recursive?}`: cấp quyền `r/w/x` (1..7).
 *
 * Ghi đè quyền cũ nếu đã có và tự động chuyển mục sang chế độ `SHARED`.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (chủ sở hữu).
 * @param[in]  args  JSON tham số chứa `id`, `username`, `permissions` và tùy chọn `recursive`.
 * @param[out] data  Nhận `{id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_grant(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh `REVOKE {id, username, recursive?}`: thu hồi quyền đã cấp của một người.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (chủ sở hữu).
 * @param[in]  args  JSON tham số chứa `id`, `username` và tùy chọn `recursive`.
 * @param[out] data  Nhận `{id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_revoke(Client *c, const cJSON *args, cJSON **data);
#endif
