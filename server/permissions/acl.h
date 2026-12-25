#ifndef ACL_H
#define ACL_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Hỏi: user có được làm action trên resource này không? Được thì trả OK, không thì FORBIDDEN. */
Result acl_can(int64_t user_id, int64_t resource_id, Action action);

/* Mỗi hàm xử lý một lệnh cùng tên; chỉ chủ tài nguyên gọi được. */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data);
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data);
Result handle_grant(Client *c, const cJSON *args, cJSON **data);
Result handle_revoke(Client *c, const cJSON *args, cJSON **data);
#endif
