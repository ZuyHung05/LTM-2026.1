#ifndef AUTH_H
#define AUTH_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Thông tin công khai của một tài khoản. */
typedef struct {
    int64_t id, root_id;
    char username[33], display_name[101];
} Profile;

/* Tạo user và thư mục root trong một transaction; chỉ ghi out khi OK. */
Result auth_register(const char *username, const char *password, Profile *out);

/* Mỗi hàm xử lý một lệnh cùng tên. */
Result handle_register(Client *c, const cJSON *args, cJSON **data);
Result handle_login(Client *c, const cJSON *args, cJSON **data);
Result handle_logout(Client *c);
Result handle_get_profile(Client *c, cJSON **data);
Result handle_update_profile(Client *c, const cJSON *args, cJSON **data);
Result handle_change_password(Client *c, const cJSON *args);
#endif
