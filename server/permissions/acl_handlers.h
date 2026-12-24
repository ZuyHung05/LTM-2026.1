#ifndef ACL_HANDLERS_H
#define ACL_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Trả chế độ hiển thị và danh sách ACL của tài nguyên (chỉ chủ sở hữu). */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data);
/* Đổi visibility PRIVATE/SHARED/PUBLIC (hỗ trợ recursive trong 1 transaction). */
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data);
/* Cấp hoặc ghi đè quyền r/w/x cho user và chuyển tài nguyên sang SHARED. */
Result handle_grant(Client *c, const cJSON *args, cJSON **data);
/* Thu hồi quyền ACL của user trên tài nguyên (hỗ trợ recursive). */
Result handle_revoke(Client *c, const cJSON *args, cJSON **data);

#endif
