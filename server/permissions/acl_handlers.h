#ifndef ACL_HANDLERS_H
#define ACL_HANDLERS_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Bốn lệnh quản lý quyền; chỉ chủ sở hữu tài nguyên được gọi. */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data);
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data);
Result handle_grant(Client *c, const cJSON *args, cJSON **data);
Result handle_revoke(Client *c, const cJSON *args, cJSON **data);
#endif
