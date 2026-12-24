#ifndef AUTH_H
#define AUTH_H
#include "../protocol/types.h"
typedef struct {
    int64_t id, root_id;
    char username[33], display_name[101];
} Profile;
/* Tạo user/root trong một transaction; out thuộc caller, chỉ ghi khi OK. */
Result auth_register(const char *username, const char *password, Profile *out);
/* Xác thực password, trả profile vào out khi OK; sai credential là
 * UNAUTHENTICATED. */
Result auth_login(const char *username, const char *password, Profile *out);
/* Đọc profile của user_id; trả NOT_FOUND nếu user/root không tồn tại. */
Result auth_profile(int64_t user_id, Profile *out);
/* Sửa tên hiển thị và trả profile mới; input mượn, không đổi username. */
Result auth_update_profile(int64_t user_id, const char *display_name, Profile *out);

/**
 * @brief Đổi mật khẩu của người dùng sau khi xác minh mật khẩu cũ.
 *
 * Sinh salt ngẫu nhiên mới và băm lại bằng PBKDF2-HMAC-SHA256 trước khi cập nhật SQLite.
 *
 * @param[in] user_id       ID người dùng đã đăng nhập.
 * @param[in] old_password  Mật khẩu hiện tại do người dùng cung cấp.
 * @param[in] new_password  Mật khẩu mới cần lưu.
 * @return RESULT_OK khi đổi thành công; FORBIDDEN nếu mật khẩu cũ sai;
 *         NOT_FOUND nếu user không tồn tại; INTERNAL_ERROR nếu băm lỗi; IO_ERROR nếu SQLite lỗi.
 */
Result auth_change_password(int64_t user_id, const char *old_password, const char *new_password);
#endif
