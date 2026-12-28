#ifndef MANIFEST_H
#define MANIFEST_H
#include "../net/client.h"
#include "../protocol/types.h"
#include <cjson/cJSON.h>

/**
 * @brief Xử lý `MANIFEST_PAGE {parent_id, entries:[{path, kind}]}` khi upload thư mục.
 *
 * Duyệt từng mục (cha đứng trước con) trong một transaction SQLite: tạo sẵn các thư mục `DIR`
 * (kể cả thư mục rỗng) và trả danh sách `folder_ids` tương ứng để client biết nơi upload từng file.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON tham số chứa `parent_id` và mảng `entries`.
 * @param[out] data  Nhận `{folder_ids:[...]}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY, IO_ERROR.
 */
Result handle_manifest_page(Client *c, const cJSON *args, cJSON **data);

/**
 * @brief Xử lý `GET_MANIFEST {id, cursor?}` khi tải thư mục về: trả một trang cây DFS kèm `total`.
 *
 * Cha luôn xuất hiện trước con; kiểm quyền đọc toàn bộ mục trước khi trả trang.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON tham số chứa `id` thư mục gốc và tùy chọn `cursor`.
 * @param[out] data  Nhận `{entries:[{id, path, kind, size}], total, next_cursor}` (caller sở hữu).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_get_manifest(Client *c, const cJSON *args, cJSON **data);
#endif
