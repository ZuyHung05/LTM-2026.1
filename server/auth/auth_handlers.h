#ifndef AUTH_HANDLERS_H
#define AUTH_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Tạo tài khoản mới và thư mục gốc root (không tự đăng nhập). */
Result handle_register(Client *c, const cJSON *args, cJSON **data);
/* Xác thực mật khẩu, áp dụng giới hạn thử sai và gắn phiên vào socket. */
Result handle_login(Client *c, const cJSON *args, cJSON **data);
/* Hủy transfer/khóa của socket và xóa phiên đăng nhập nhưng giữ kết nối mở. */
Result handle_logout(Client *c, const cJSON *args, cJSON **data);
/* Đọc thông tin hồ sơ công khai của người dùng hiện tại. */
Result handle_get_profile(Client *c, const cJSON *args, cJSON **data);
/* Cập nhật tên hiển thị display_name và trả hồ sơ mới. */
Result handle_update_profile(Client *c, const cJSON *args, cJSON **data);
/* Đổi mật khẩu sau khi xác minh mật khẩu cũ; giữ nguyên các phiên khác. */
Result handle_change_password(Client *c, const cJSON *args, cJSON **data);

#endif
