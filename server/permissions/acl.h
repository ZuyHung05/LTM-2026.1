#ifndef ACL_H
#define ACL_H
#include "../protocol/types.h"
/* Kiểm action của user trên resource; trả OK hoặc FORBIDDEN/lỗi tra cứu. */
Result acl_can(int64_t user_id, int64_t resource_id, Action action);
#endif
