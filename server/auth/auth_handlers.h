#ifndef AUTH_HANDLERS_H
#define AUTH_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Xử lý lệnh REGISTER tạo tài khoản mới và thư mục gốc `root`.
 *
 * @param[in]  c     Kết nối client (phải chưa đăng nhập).
 * @param[in]  args  JSON chứa `username` và `password`.
 * @param[out] data  Nhận object JSON profile (caller sở hữu và giải phóng).
 * @return RESULT_OK, INVALID_STATE, BAD_REQUEST, CONFLICT, INTERNAL_ERROR hoặc IO_ERROR.
 */
Result handle_register(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh LOGIN xác thực người dùng và gắn phiên vào socket.
 *
 * @param[in,out] c     Kết nối client cần đăng nhập.
 * @param[in]     args  JSON chứa `username` và `password`.
 * @param[out]    data  Nhận object JSON profile (caller sở hữu và giải phóng).
 * @return RESULT_OK, INVALID_STATE, BAD_REQUEST, UNAUTHENTICATED hoặc IO_ERROR.
 */
Result handle_login(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh LOGOUT dọn transfer/lock và xóa phiên đăng nhập của socket.
 *
 * @param[in,out] c     Kết nối client đang đăng nhập (giữ nguyên socket mở).
 * @param[in]     args  Object JSON tham số (không dùng).
 * @param[out]    data  Không gán thêm dữ liệu (có thể giữ NULL).
 * @return RESULT_OK hoặc UNAUTHENTICATED.
 */
Result handle_logout(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh GET_PROFILE lấy thông tin hồ sơ người dùng hiện tại.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  Object JSON tham số (không dùng).
 * @param[out] data  Nhận object JSON profile (caller sở hữu và giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, NOT_FOUND hoặc IO_ERROR.
 */
Result handle_get_profile(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh UPDATE_PROFILE cập nhật tên hiển thị `display_name`.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa trường `display_name`.
 * @param[out] data  Nhận object JSON profile mới (caller sở hữu và giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND hoặc IO_ERROR.
 */
Result handle_update_profile(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh CHANGE_PASSWORD đổi mật khẩu tài khoản hiện tại.
 *
 * Các phiên khác đang đăng nhập của cùng người dùng vẫn được giữ nguyên.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `old_password` và `new_password` (8..128 byte).
 * @param[out] data  Không gán thêm dữ liệu (trả object rỗng khi thành công).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, FORBIDDEN, NOT_FOUND, INTERNAL_ERROR hoặc IO_ERROR.
 */
Result handle_change_password(Client *c, const cJSON *args, cJSON **data);

#endif
