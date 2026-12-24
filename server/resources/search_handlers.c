#include "search_handlers.h"
#include "resource.h"
#include "resource_handlers.h"
#include "search.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include <sqlite3.h>
#include <string.h>

typedef struct {
    cJSON *items;
    int64_t user_id;
} SearchCtx;

/**
 * @brief Dựng đường dẫn logic từ điểm mount được chia sẻ hoặc từ thư mục gốc của user.
 *
 * Khi gặp tài nguyên SHARED/PUBLIC của người khác thì dừng để không làm lộ tên cha PRIVATE.
 * Nếu tổng độ dài vượt giới hạn 1024 byte thì giữ phần đuôi và rút gọn phần đầu thành `/...`.
 *
 * @param[in]  item     Tài nguyên cần dựng đường dẫn.
 * @param[in]  user_id  ID người dùng đang tìm kiếm.
 * @param[out] out      Bộ đệm 1024 byte nhận đường dẫn kết quả (thuộc caller).
 * @return RESULT_OK khi dựng xong; mã lỗi từ `resource_get()` nếu tra cha thất bại.
 */
static Result logical_path(const Resource *item, int64_t user_id, char out[1024]) {
    out[0] = '\0';
    Resource cur = *item;
    while (cur.parent_id > 0) {
        size_t name_len = strlen(cur.name);
        size_t old_len = strlen(out);
        /* Đường dẫn quá dài: giữ phần cuối, thay các cha phía trên bằng "/...". */
        if (name_len + old_len + 2 > 1024 - 4) {
            memmove(out + 4, out, old_len + 1);
            memcpy(out, "/...", 4);
            break;
        }
        memmove(out + name_len + 1, out, old_len + 1);
        out[0] = '/';
        memcpy(out + 1, cur.name, name_len);
        if (cur.owner_id != user_id && cur.visibility != PRIVATE) {
            break;
        }
        Result r = resource_get(cur.parent_id, &cur);
        if (r != RESULT_OK) {
            return r;
        }
    }
    return RESULT_OK;
}

/**
 * @brief Callback của `resource_search()`: lọc ACL và dựng đối tượng JSON kết quả tìm kiếm.
 *
 * Bỏ qua mục bị `FORBIDDEN`; trả lỗi ngay nếu SQLite/ACL gặp lỗi hệ thống.
 *
 * @param[in]     item    Ứng viên tài nguyên đọc từ SQLite.
 * @param[in,out] opaque  Con trỏ `SearchCtx*` chứa `user_id` và mảng `items`.
 * @return RESULT_OK khi xử lý xong ứng viên; mã lỗi nếu truy vấn DB hoặc cấp phát JSON thất bại.
 */
static Result search_visit(const Resource *item, void *opaque) {
    SearchCtx *ctx = opaque;
    Action action = (item->kind == RESOURCE_DIR) ? ACTION_LIST : ACTION_READ;
    Result r = acl_can(ctx->user_id, item->id, action);
    if (r == FORBIDDEN) {
        return RESULT_OK;
    }
    if (r != RESULT_OK) {
        return r;
    }

    char path[1024];
    r = logical_path(item, ctx->user_id, path);
    if (r != RESULT_OK) {
        return r;
    }

    /* Tra cứu username của chủ sở hữu để trả kèm kết quả tìm kiếm. */
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "SELECT username FROM users WHERE id=?", -1,
                           &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, item->owner_id);
    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return IO_ERROR;
    }
    const char *owner = (const char *)sqlite3_column_text(stmt, 0);

    int permissions = 0;
    r = resource_permissions(ctx->user_id, item, &permissions);
    if (r != RESULT_OK) {
        sqlite3_finalize(stmt);
        return r;
    }

    cJSON *obj = cJSON_CreateObject();
    if (obj == NULL) {
        sqlite3_finalize(stmt);
        return IO_ERROR;
    }

    int64_t visible_parent = item->parent_id;
    if (item->owner_id != ctx->user_id && item->visibility != PRIVATE) {
        visible_parent = 0;
    }
    const char *vis = "PRIVATE";
    if (item->visibility == PUBLIC) {
        vis = "PUBLIC";
    } else if (item->visibility == SHARED) {
        vis = "SHARED";
    }

    cJSON_AddNumberToObject(obj, "id", (double)item->id);
    cJSON_AddNumberToObject(obj, "parent_id", (double)visible_parent);
    cJSON_AddNumberToObject(obj, "owner_id", (double)item->owner_id);
    cJSON_AddStringToObject(obj, "owner", owner);
    cJSON_AddStringToObject(obj, "name", item->name);
    cJSON_AddStringToObject(obj, "kind", (item->kind == RESOURCE_DIR) ? "DIR" : "FILE");
    cJSON_AddStringToObject(obj, "visibility", vis);
    cJSON_AddNumberToObject(obj, "size", (double)item->size);
    cJSON_AddStringToObject(obj, "logical_path", path);
    cJSON_AddNumberToObject(obj, "permissions", permissions);
    sqlite3_finalize(stmt);
    cJSON_AddItemToArray(ctx->items, obj);
    return RESULT_OK;
}

/**
 * @brief Đọc một trang cho SEARCH, LIST_SHARED hoặc LIST_PUBLIC với cùng quy tắc cursor.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  mode  Chế độ tìm kiếm (`SEARCH_NAME`, `SEARCH_SHARED`, `SEARCH_PUBLIC`).
 * @param[in]  args  JSON chứa `query` (khi SEARCH_NAME), `limit?`, `after_id?`.
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
static Result dispatch_search(Client *c, SearchMode mode, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc và kiểm tra query (nếu cần), limit (1..50) và after_id (>= 0). */
    const char *query = NULL;
    if (mode == SEARCH_NAME) {
        const cJSON *q = cJSON_GetObjectItemCaseSensitive(args, "query");
        if (!cJSON_IsString(q) || q->valuestring == NULL) {
            return BAD_REQUEST;
        }
        query = q->valuestring;
        if (strlen(query) < 1 || strlen(query) > 255) {
            return BAD_REQUEST;
        }
    }

    int limit = 20;
    const cJSON *lim = cJSON_GetObjectItemCaseSensitive(args, "limit");
    if (lim != NULL) {
        if (!cJSON_IsNumber(lim) || lim->valuedouble < 1 || lim->valuedouble > 50 ||
            (int)lim->valuedouble != lim->valuedouble) {
            return BAD_REQUEST;
        }
        limit = (int)lim->valuedouble;
    }

    int64_t after = 0;
    const cJSON *cur = cJSON_GetObjectItemCaseSensitive(args, "after_id");
    if (cur != NULL) {
        if (!cJSON_IsNumber(cur) || cur->valuedouble < 0 ||
            (int64_t)cur->valuedouble != cur->valuedouble) {
            return BAD_REQUEST;
        }
        after = (int64_t)cur->valuedouble;
    }

    /* 2. Thực hiện truy vấn và gom các ứng viên được quyền xem vào mảng `items`. */
    *data = cJSON_CreateObject();
    if (*data == NULL) {
        return IO_ERROR;
    }
    cJSON *items = cJSON_AddArrayToObject(*data, "items");
    if (items == NULL) {
        return IO_ERROR;
    }

    SearchCtx ctx = {items, c->user_id};
    int64_t next = 0;
    Result r = resource_search(mode, c->user_id, query, after, limit, search_visit, &ctx, &next);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Ghi con trỏ trang kế tiếp (null khi đã quét hết). */
    if (next > 0) {
        cJSON_AddNumberToObject(*data, "next_after_id", (double)next);
    } else {
        cJSON_AddNullToObject(*data, "next_after_id");
    }
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh SEARCH tìm file/thư mục theo tên (substring literal).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `query`, `limit?`, `after_id?`.
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_search(Client *c, const cJSON *args, cJSON **data) {
    return dispatch_search(c, SEARCH_NAME, args, data);
}

/**
 * @brief Xử lý lệnh LIST_SHARED liệt kê mục được chia sẻ trực tiếp cho user.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `limit?`, `after_id?`.
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_shared(Client *c, const cJSON *args, cJSON **data) {
    return dispatch_search(c, SEARCH_SHARED, args, data);
}

/**
 * @brief Xử lý lệnh LIST_PUBLIC liệt kê các mục PUBLIC trên toàn server.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `limit?`, `after_id?`.
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_public(Client *c, const cJSON *args, cJSON **data) {
    return dispatch_search(c, SEARCH_PUBLIC, args, data);
}
