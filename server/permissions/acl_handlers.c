#include "acl_handlers.h"
#include "acl.h"
#include "../database/db.h"
#include "../protocol/json_args.h"
#include "../resources/resource.h"
#include "../resources/resource_handlers.h"
#include "../resources/tree.h"
#include <stdlib.h>
#include <string.h>

typedef enum { CHANGE_VISIBILITY, CHANGE_GRANT, CHANGE_REVOKE } ChangeType;

/* Một thay đổi quyền cần áp dụng cho một tài nguyên hoặc cả cây. */
typedef struct {
    ChangeType type;
    const char *visibility; /* dùng cho CHANGE_VISIBILITY */
    int64_t user_id;        /* dùng cho CHANGE_GRANT và CHANGE_REVOKE */
    int permissions;        /* dùng cho CHANGE_GRANT */
} AclChange;

/**
 * @brief Đọc `id` trong `args` và xác minh người gọi có quyền chia sẻ (là chủ, không phải root).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa trường `id`.
 * @param[out] out   Struct nhận metadata tài nguyên (thuộc caller).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
static Result read_owned_resource(Client *c, const cJSON *args, Resource *out) {
    if (!c->authenticated) return UNAUTHENTICATED;
    int64_t id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) return BAD_REQUEST;
    Result r = resource_get(id, out);
    if (r != RESULT_OK) return r;
    if (out->parent_id == 0) return FORBIDDEN; /* Thư mục root luôn là của riêng. */
    return acl_can(c->user_id, id, ACTION_SHARE);
}

/**
 * @brief Tìm ID người dùng theo trường `username` trong `args`.
 *
 * @param[in]  args     JSON chứa trường `username`.
 * @param[out] user_id  Con trỏ nhận ID người dùng tìm được (thuộc caller).
 * @return RESULT_OK, BAD_REQUEST nếu thiếu/sai kiểu, NOT_FOUND nếu không tồn tại, hoặc IO_ERROR.
 */
static Result read_target_user(const cJSON *args, int64_t *user_id) {
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "username");
    if (!cJSON_IsString(name)) return BAD_REQUEST;
    sqlite3_stmt *stmt = db_prepare("SELECT id FROM users WHERE username = ?");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_text(stmt, 1, name->valuestring, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) *user_id = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) return RESULT_OK;
    return (step == SQLITE_DONE) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Áp dụng một thay đổi quyền (`CHANGE_VISIBILITY`/`CHANGE_GRANT`/`CHANGE_REVOKE`) cho một mục.
 *
 * @param[in] id      ID tài nguyên cần cập nhật.
 * @param[in] change  Mô tả thay đổi quyền cần áp dụng.
 * @return RESULT_OK nếu thành công; IO_ERROR nếu SQLite lỗi.
 */
static Result change_one(int64_t id, const AclChange *change) {
    switch (change->type) {
    case CHANGE_VISIBILITY: return acl_set_visibility(id, change->visibility);
    case CHANGE_GRANT:      return acl_grant(id, change->user_id, change->permissions);
    default:                return acl_revoke(id, change->user_id);
    }
}

/**
 * @brief Áp dụng thay đổi quyền cho mọi mục do `owner_id` sở hữu bên trong cây `root_id`.
 *
 * Các mục của người khác nằm trong cây được bỏ qua an toàn.
 *
 * @param[in] owner_id  ID chủ sở hữu thực hiện lệnh.
 * @param[in] root_id   ID gốc cây cần áp dụng đệ quy.
 * @param[in] change    Mô tả thay đổi quyền cần áp dụng.
 * @return RESULT_OK, TOO_LARGE, NOT_FOUND hoặc IO_ERROR.
 */
static Result change_tree(int64_t owner_id, int64_t root_id, const AclChange *change) {
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) return IO_ERROR;
    Result r = tree_snapshot(root_id, tree);
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        const Resource *item = &tree->entries[i].resource;
        if (item->owner_id == owner_id) r = change_one(item->id, change);
    }
    free(tree);
    return r;
}

/**
 * @brief Ghi thay đổi quyền trong một transaction SQLite; hỗ trợ `recursive: true` cho cả cây.
 *
 * Nếu bất kỳ bước nào lỗi sẽ `ROLLBACK` toàn bộ transaction.
 *
 * @param[in]  c       Kết nối client đã đăng nhập.
 * @param[in]  args    JSON chứa tùy chọn `recursive?`.
 * @param[in]  id      ID tài nguyên đích.
 * @param[in]  change  Mô tả thay đổi quyền cần lưu.
 * @param[out] data    Nhận `{id}` khi COMMIT thành công (caller giải phóng).
 * @return RESULT_OK, TOO_LARGE, NOT_FOUND hoặc IO_ERROR.
 */
static Result save_change(Client *c, const cJSON *args, int64_t id, const AclChange *change,
                          cJSON **data) {
    if (sqlite3_exec(db_handle(), "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return IO_ERROR;
    Result r = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "recursive"))
                   ? change_tree(c->user_id, id, change)
                   : change_one(id, change);
    if (r == RESULT_OK && sqlite3_exec(db_handle(), "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        r = IO_ERROR;
    if (r != RESULT_OK) {
        sqlite3_exec(db_handle(), "ROLLBACK", NULL, NULL, NULL);
        return r;
    }
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    return RESULT_OK;
}

/**
 * @brief Xử lý `GET_ACL {id}`: trả chế độ hiển thị và danh sách quyền đã cấp cho từng user.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (phải là chủ tài nguyên).
 * @param[in]  args  JSON chứa `id` tài nguyên.
 * @param[out] data  Nhận `{id, visibility, entries:[{username, permissions}]}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data) {
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) return r;

    sqlite3_stmt *stmt = db_prepare("SELECT users.username, acl.permissions FROM acl "
                                    "JOIN users ON users.id = acl.user_id "
                                    "WHERE acl.resource_id = ? ORDER BY users.username");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, item.id);

    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    cJSON_AddStringToObject(*data, "visibility", visibility_name(item.visibility));
    cJSON *entries = cJSON_AddArrayToObject(*data, "entries");
    int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        cJSON *entry = cJSON_CreateObject();
        cJSON_AddStringToObject(entry, "username", (const char *)sqlite3_column_text(stmt, 0));
        cJSON_AddNumberToObject(entry, "permissions", sqlite3_column_int(stmt, 1));
        cJSON_AddItemToArray(entries, entry);
    }
    sqlite3_finalize(stmt);
    return (step == SQLITE_DONE) ? RESULT_OK : IO_ERROR;
}

/**
 * @brief Xử lý `SET_VISIBILITY {id, visibility, recursive?}` đổi chế độ PRIVATE/SHARED/PUBLIC.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (phải là chủ tài nguyên).
 * @param[in]  args  JSON chứa `id`, `visibility` và `recursive?`.
 * @param[out] data  Nhận `{id}` khi thành công (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data) {
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) return r;
    const cJSON *visibility = cJSON_GetObjectItemCaseSensitive(args, "visibility");
    if (!cJSON_IsString(visibility)) return BAD_REQUEST;
    const char *name = visibility->valuestring;
    if (strcmp(name, "PRIVATE") != 0 && strcmp(name, "SHARED") != 0 && strcmp(name, "PUBLIC") != 0)
        return BAD_REQUEST;

    AclChange change = {.type = CHANGE_VISIBILITY, .visibility = name};
    return save_change(c, args, item.id, &change, data);
}

/**
 * @brief Xử lý `GRANT {id, username, permissions, recursive?}` cấp/ghi đè quyền và chuyển SHARED.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (phải là chủ tài nguyên).
 * @param[in]  args  JSON chứa `id`, `username`, `permissions` (1..7) và `recursive?`.
 * @param[out] data  Nhận `{id}` khi thành công (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_grant(Client *c, const cJSON *args, cJSON **data) {
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) return r;
    AclChange change = {.type = CHANGE_GRANT};
    int64_t permissions = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "permissions"), &permissions) ||
        permissions > 7)
        return BAD_REQUEST;
    change.permissions = (int)permissions;
    r = read_target_user(args, &change.user_id);
    if (r != RESULT_OK) return r;
    if (change.user_id == c->user_id) return BAD_REQUEST; /* Chủ sở hữu đã có đủ quyền. */
    return save_change(c, args, item.id, &change, data);
}

/**
 * @brief Xử lý `REVOKE {id, username, recursive?}` thu hồi quyền của một user trên tài nguyên.
 *
 * @param[in]  c     Kết nối client đã đăng nhập (phải là chủ tài nguyên).
 * @param[in]  args  JSON chứa `id`, `username` và `recursive?`.
 * @param[out] data  Nhận `{id}` khi thành công (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_revoke(Client *c, const cJSON *args, cJSON **data) {
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) return r;
    AclChange change = {.type = CHANGE_REVOKE};
    r = read_target_user(args, &change.user_id);
    if (r != RESULT_OK) return r;
    return save_change(c, args, item.id, &change, data);
}
