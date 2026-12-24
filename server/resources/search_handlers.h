#ifndef SEARCH_HANDLERS_H
#define SEARCH_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Tìm file/thư mục theo tên (substring literal), lọc ACL và phân trang. */
Result handle_search(Client *c, const cJSON *args, cJSON **data);
/* Liệt kê các tài nguyên được chia sẻ trực tiếp cho user hiện tại. */
Result handle_list_shared(Client *c, const cJSON *args, cJSON **data);
/* Liệt kê các tài nguyên công khai (PUBLIC) có phân trang. */
Result handle_list_public(Client *c, const cJSON *args, cJSON **data);

#endif
