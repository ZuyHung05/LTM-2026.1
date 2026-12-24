#ifndef AUTH_H
#define AUTH_H
#include "../protocol/types.h"
typedef struct {
    int64_t id, root_id;
    char username[33], display_name[101];
} Profile;
/* Tạo user và thư mục root trong một transaction; out thuộc caller, chỉ ghi khi OK. */
Result auth_register(const char *username, const char *password, Profile *out);
/* Xác thực password, trả profile vào out khi OK; sai credential trả UNAUTHENTICATED. */
Result auth_login(const char *username, const char *password, Profile *out);
/* Đọc profile của user_id; trả NOT_FOUND nếu user hoặc root không tồn tại. */
Result auth_profile(int64_t user_id, Profile *out);
/* Sửa tên hiển thị và trả profile mới; input mượn, không đổi username. */
Result auth_update_profile(int64_t user_id, const char *display_name, Profile *out);
/* Xác minh mật khẩu cũ rồi lưu salt/hash PBKDF2 mới cho user_id. */
Result auth_change_password(int64_t user_id, const char *old_password, const char *new_password);
#endif
