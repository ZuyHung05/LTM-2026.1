#ifndef SEARCH_H
#define SEARCH_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/* Mỗi hàm xử lý một lệnh cùng tên. */
Result handle_search(Client *c, const cJSON *args, cJSON **data);
Result handle_list_shared(Client *c, const cJSON *args, cJSON **data);
Result handle_list_public(Client *c, const cJSON *args, cJSON **data);
#endif
