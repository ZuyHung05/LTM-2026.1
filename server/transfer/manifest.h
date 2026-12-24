#ifndef MANIFEST_H
#define MANIFEST_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Upload thư mục: nhận một trang manifest, tạo thư mục và báo nơi đặt từng file. */
Result handle_manifest_page(Client *c, const cJSON *args, cJSON **data);
/* Download thư mục: trả một trang manifest của cây, cha luôn đứng trước con. */
Result handle_get_manifest(Client *c, const cJSON *args, cJSON **data);
#endif
