#include "auth_handlers.h"
#include "auth.h"
#include "../resources/locks.h"
#include "../transfer/transfer.h"
#include <stddef.h>
#include <string.h>

typedef enum { FIELD_USERNAME, FIELD_PASSWORD, FIELD_DISPLAY_NAME } AuthField;

/**
 * @brief Chuyển struct Profile sang object JSON công khai.
 *
 * Chỉ xuất `id`, `root_id`, `username`, `display_name`; không bao giờ xuất salt/hash.
 *
 * @param[in] p  Con trỏ tới struct Profile hợp lệ.
 * @return Con trỏ `cJSON*` mới cấp phát (caller chịu trách nhiệm `cJSON_Delete`),
 *         hoặc NULL nếu cấp phát thất bại.
 */
static cJSON *profile_json(const Profile *p) {
    cJSON *obj = cJSON_CreateObject();
    if (obj == NULL) {
        return NULL;
    }
    cJSON_AddNumberToObject(obj, "id", (double)p->id);
    cJSON_AddNumberToObject(obj, "root_id", (double)p->root_id);
    cJSON_AddStringToObject(obj, "username", p->username);
    cJSON_AddStringToObject(obj, "display_name", p->display_name);
    return obj;
}

/**
 * @brief Kiểm tra chuỗi đầu vào cho các trường xác thực và hồ sơ.
 *
 * Quy tắc: `username` 3..32 ký tự ASCII chữ/số/gạch dưới; `password` 8..128 byte;
 * `display_name` 0..100 byte UTF-8.
 *
 * @param[in] item   Phần tử cJSON cần kiểm tra.
 * @param[in] field  Loại trường cần áp dụng quy tắc kiểm tra.
 * @return 1 nếu chuỗi hợp lệ; 0 nếu thiếu, sai kiểu hoặc vi phạm quy tắc.
 */
static int valid_string(const cJSON *item, AuthField field) {
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return 0;
    }
    const char *s = item->valuestring;
    size_t len = strlen(s);

    if (field == FIELD_USERNAME) {
        if (len < 3 || len > 32) {
            return 0;
        }
        return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == len;
    }
    if (field == FIELD_PASSWORD) {
        return len >= 8 && len <= 128;
    }
    return len <= 100;
}

/**
 * @brief Xử lý lệnh REGISTER tạo tài khoản mới và thư mục gốc `root`.
 *
 * Từ chối nếu socket hiện đang đăng nhập. Không tự đăng nhập sau khi tạo.
 *
 * @param[in]  c     Kết nối client hiện tại.
 * @param[in]  args  JSON chứa `username` và `password`.
 * @param[out] data  Nhận object JSON profile (caller giải phóng bằng `cJSON_Delete`).
 * @return RESULT_OK khi tạo thành công; INVALID_STATE nếu đang đăng nhập;
 *         BAD_REQUEST nếu sai định dạng; CONFLICT nếu trùng username;
 *         INTERNAL_ERROR hoặc IO_ERROR khi băm/SQLite lỗi.
 */
Result handle_register(Client *c, const cJSON *args, cJSON **data) {
    if (c->authenticated) {
        return INVALID_STATE;
    }

    /* 1. Đọc và kiểm tra định dạng username/password. */
    const cJSON *u = cJSON_GetObjectItemCaseSensitive(args, "username");
    const cJSON *p = cJSON_GetObjectItemCaseSensitive(args, "password");
    if (!valid_string(u, FIELD_USERNAME) || !valid_string(p, FIELD_PASSWORD)) {
        return BAD_REQUEST;
    }

    /* 2. Ghi user + thư mục root mới vào SQLite trong cùng transaction. */
    Profile profile;
    Result r = auth_register(u->valuestring, p->valuestring, &profile);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Trả thông tin hồ sơ công khai. */
    *data = profile_json(&profile);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh LOGIN xác thực mật khẩu và gắn phiên vào socket.
 *
 * Nếu đăng nhập sai đủ `MAX_LOGIN_FAILURES` lần trên cùng kết nối thì trả `FORBIDDEN`
 * ngay mà không chạy PBKDF2 nữa. Đăng nhập đúng sẽ đặt lại bộ đếm về 0.
 *
 * @param[in,out] c     Kết nối client được gắn phiên và cập nhật `login_failures`.
 * @param[in]     args  JSON chứa `username` và `password`.
 * @param[out]    data  Nhận object JSON profile (caller giải phóng bằng `cJSON_Delete`).
 * @return RESULT_OK khi đăng nhập thành công; INVALID_STATE nếu đã đăng nhập;
 *         FORBIDDEN nếu vượt giới hạn thử sai trên kết nối; BAD_REQUEST nếu sai định dạng;
 *         UNAUTHENTICATED nếu sai tài khoản/mật khẩu; IO_ERROR khi SQLite lỗi.
 */
Result handle_login(Client *c, const cJSON *args, cJSON **data) {
    if (c->authenticated) {
        return INVALID_STATE;
    }
    if (c->login_failures >= MAX_LOGIN_FAILURES) {
        return FORBIDDEN;
    }

    /* 1. Đọc và kiểm tra định dạng đầu vào. */
    const cJSON *u = cJSON_GetObjectItemCaseSensitive(args, "username");
    const cJSON *p = cJSON_GetObjectItemCaseSensitive(args, "password");
    if (!valid_string(u, FIELD_USERNAME) || !valid_string(p, FIELD_PASSWORD)) {
        return BAD_REQUEST;
    }

    /* 2. Xác thực thông tin đăng nhập qua SQLite + PBKDF2. */
    Profile profile;
    Result r = auth_login(u->valuestring, p->valuestring, &profile);
    if (r == UNAUTHENTICATED) {
        c->login_failures++;
        return r;
    }
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Đặt lại bộ đếm thử sai và gắn phiên đăng nhập vào chính socket `c` này. */
    c->login_failures = 0;
    c->authenticated = 1;
    c->user_id = profile.id;
    c->cwd_id = profile.root_id;
    c->root_id = profile.root_id;
    *data = profile_json(&profile);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh LOGOUT dọn transfer/lock và xóa phiên đăng nhập của socket.
 *
 * Giữ kết nối TCP mở để client có thể đăng nhập lại bằng tài khoản khác.
 *
 * @param[in,out] c     Kết nối client hiện đang đăng nhập.
 * @param[in]     args  Object JSON tham số (không dùng).
 * @param[out]    data  Không sử dụng.
 * @return RESULT_OK nếu đăng xuất thành công; UNAUTHENTICATED nếu chưa đăng nhập.
 */
Result handle_logout(Client *c, const cJSON *args, cJSON **data) {
    (void)args;
    (void)data;
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* Dọn mọi transfer và khóa/đặt chỗ gắn với slot này trước khi xóa phiên. */
    transfer_cleanup(c);
    lock_release_client((int)(c - clients));
    c->authenticated = 0;
    c->user_id = 0;
    c->cwd_id = 0;
    c->root_id = 0;
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh GET_PROFILE đọc hồ sơ hiện tại của phiên đang đăng nhập.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  Object JSON tham số (không dùng).
 * @param[out] data  Nhận object JSON profile (caller giải phóng bằng `cJSON_Delete`).
 * @return RESULT_OK, UNAUTHENTICATED, NOT_FOUND hoặc IO_ERROR.
 */
Result handle_get_profile(Client *c, const cJSON *args, cJSON **data) {
    (void)args;
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    Profile profile;
    Result r = auth_profile(c->user_id, &profile);
    if (r != RESULT_OK) {
        return r;
    }
    *data = profile_json(&profile);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh UPDATE_PROFILE cập nhật tên hiển thị `display_name`.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `display_name` (0..100 byte UTF-8).
 * @param[out] data  Nhận object JSON profile sau cập nhật (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND hoặc IO_ERROR.
 */
Result handle_update_profile(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "display_name");
    if (!valid_string(name, FIELD_DISPLAY_NAME)) {
        return BAD_REQUEST;
    }

    Profile profile;
    Result r = auth_update_profile(c->user_id, name->valuestring, &profile);
    if (r != RESULT_OK) {
        return r;
    }
    *data = profile_json(&profile);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh CHANGE_PASSWORD đổi mật khẩu tài khoản hiện tại.
 *
 * Kiểm tra độ dài cả `old_password` và `new_password` (8..128 byte); không đăng xuất
 * các phiên khác của cùng tài khoản.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `old_password` và `new_password`.
 * @param[out] data  Không gán dữ liệu (response trả `data: {}`).
 * @return RESULT_OK khi đổi thành công; UNAUTHENTICATED nếu chưa đăng nhập;
 *         BAD_REQUEST nếu sai định dạng; FORBIDDEN nếu mật khẩu cũ sai;
 *         NOT_FOUND, INTERNAL_ERROR hoặc IO_ERROR khi lỗi hệ thống.
 */
Result handle_change_password(Client *c, const cJSON *args, cJSON **data) {
    (void)data;
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    const cJSON *old_p = cJSON_GetObjectItemCaseSensitive(args, "old_password");
    const cJSON *new_p = cJSON_GetObjectItemCaseSensitive(args, "new_password");
    if (!valid_string(old_p, FIELD_PASSWORD) || !valid_string(new_p, FIELD_PASSWORD)) {
        return BAD_REQUEST;
    }

    return auth_change_password(c->user_id, old_p->valuestring, new_p->valuestring);
}
