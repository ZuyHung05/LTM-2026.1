#ifndef ACL_H
#define ACL_H
#include "../protocol/types.h"
/* Kiểm action của user trên resource; trả OK hoặc FORBIDDEN/lỗi tra cứu. */
Result acl_can(int64_t user_id, int64_t resource_id, Action action);
/* Thay đổi quyền trên đúng một tài nguyên; handler đã kiểm tra chủ sở hữu. */
Result acl_set_visibility(int64_t resource_id, const char *visibility);
Result acl_grant(int64_t resource_id, int64_t user_id, int permissions);
Result acl_revoke(int64_t resource_id, int64_t user_id);
#endif
