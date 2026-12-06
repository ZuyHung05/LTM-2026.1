#include "acl.h"
#include "../database/db.h"
#include "../resources/resource.h"
#include <sqlite3.h>

/**
 * @brief Kiểm các bit quyền được cấp ngay trên một tài nguyên.
 *
 * Owner có toàn quyền tại chính tài nguyên. PUBLIC chỉ cấp quyền đọc;
 * thư mục PUBLIC còn cho phép duyệt. SHARED đọc bit từ bảng acl.
 * Hàm này chưa kiểm đường đi qua các thư mục cha.
 *
 * @param[in] user ID người dùng đã đăng nhập.
 * @param[in] resource Tài nguyên cần kiểm.
 * @param[in] required Các bit r/w/x cần có.
 * @return RESULT_OK nếu đủ quyền, FORBIDDEN nếu thiếu,
 *         IO_ERROR nếu SQLite lỗi.
 */
static Result local_permission(int64_t user, const Resource *resource, int required) {
    if (resource->owner_id == user) {
        return RESULT_OK;
    }
    if (resource->visibility == PRIVATE) {
        return FORBIDDEN;
    }
    if (resource->visibility == PUBLIC) {
        int granted = PERM_R;
        if (resource->kind == RESOURCE_DIR) {
            granted |= PERM_X;
        }
        return (granted & required) == required ? RESULT_OK : FORBIDDEN;
    }

    /* Prepared statement giữ user/resource ID ngoài chuỗi SQL. */
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT permissions FROM acl WHERE resource_id=? AND user_id=?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(statement, 1, resource->id);
    sqlite3_bind_int64(statement, 2, user);
    int step = sqlite3_step(statement);
    Result result = IO_ERROR;
    if (step == SQLITE_ROW) {
        int granted = sqlite3_column_int(statement, 0);
        result = (granted & required) == required ? RESULT_OK : FORBIDDEN;
    } else if (step == SQLITE_DONE) {
        result = FORBIDDEN;
    }
    sqlite3_finalize(statement);
    return result;
}

/**
 * @brief Kiểm quyền trên tài nguyên và quyền duyệt trên đường tới nó.
 *
 * Tài nguyên được cấp trực tiếp bằng SHARED/PUBLIC là điểm bắt đầu truy cập;
 * không tiết lộ các thư mục riêng tư phía trên. Với tài nguyên khác,
 * kiểm x từng thư mục cha đến root của user hoặc điểm chia sẻ hợp lệ.
 * Owner của một mục trong cây người khác vẫn phải có x trên các thư mục cha.
 *
 * @param[in] user_id ID từ phiên TCP đã xác thực.
 * @param[in] resource_id ID tài nguyên cần thao tác.
 * @param[in] action Hành động quy đổi thành bit quyền.
 * @return RESULT_OK nếu được phép, FORBIDDEN nếu bị từ chối,
 *         NOT_FOUND nếu ID mất, BAD_REQUEST nếu ID sai,
 *         IO_ERROR nếu truy vấn SQLite lỗi.
 */
Result acl_can(int64_t user_id, int64_t resource_id, Action action) {
    if (user_id <= 0 || resource_id <= 0) {
        return BAD_REQUEST;
    }
    Resource resource;
    Result result = resource_get(resource_id, &resource);
    if (result != RESULT_OK) {
        return result;
    }

    int required = 0;
    switch (action) {
    case ACTION_READ:
    case ACTION_COPY:
        required = PERM_R;
        break;
    case ACTION_TRAVERSE:
        required = PERM_X;
        break;
    case ACTION_LIST:
        required = PERM_R | PERM_X;
        break;
    case ACTION_WRITE:
        required = PERM_W;
        break;
    case ACTION_CREATE:
        required = PERM_W | PERM_X;
        break;
    case ACTION_RENAME:
    case ACTION_DELETE:
    case ACTION_MOVE:
    case ACTION_SHARE:
        if (resource.owner_id != user_id) {
            return FORBIDDEN;
        }
        required = PERM_W;
        break;
    default:
        return FORBIDDEN;
    }

    result = local_permission(user_id, &resource, required);
    if (result != RESULT_OK) {
        return result;
    }
    /* Shared/Public trực tiếp mở một điểm truy cập, kể cả khi cha PRIVATE. */
    if (resource.owner_id != user_id && resource.visibility != PRIVATE) {
        return RESULT_OK;
    }
    if (resource.parent_id == 0 && resource.owner_id == user_id) {
        return RESULT_OK;
    }

    int64_t parent_id = resource.parent_id;
    while (parent_id > 0) {
        Resource parent;
        result = resource_get(parent_id, &parent);
        if (result != RESULT_OK) {
            return result;
        }
        if (parent.kind != RESOURCE_DIR) {
            return FORBIDDEN;
        }
        result = local_permission(user_id, &parent, PERM_X);
        if (result != RESULT_OK) {
            return result;
        }
        if ((parent.owner_id == user_id && parent.parent_id == 0) ||
            (parent.owner_id != user_id && parent.visibility != PRIVATE)) {
            return RESULT_OK;
        }
        parent_id = parent.parent_id;
    }
    return FORBIDDEN;
}
