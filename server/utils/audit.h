#ifndef AUDIT_H
#define AUDIT_H
#include "../protocol/types.h"
#include <stdint.h>
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, const char *result,
                 const char *detail);
#endif
