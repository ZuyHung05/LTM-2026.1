#ifndef SEARCH_HANDLERS_H
#define SEARCH_HANDLERS_H

#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Xử lý lệnh SEARCH tìm tài nguyên theo tên có lọc ACL và phân trang.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `query`, `limit?` (1..50), `after_id?` (>= 0).
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_search(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh LIST_SHARED liệt kê các tài nguyên được chia sẻ với user hiện tại.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `limit?` (1..50), `after_id?` (>= 0).
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_shared(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý lệnh LIST_PUBLIC liệt kê các tài nguyên công khai (PUBLIC).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `limit?` (1..50), `after_id?` (>= 0).
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_public(Client *c, const cJSON *args, cJSON **data);

#endif
