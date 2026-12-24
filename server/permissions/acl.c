#include "acl.h"
#include "../database/db.h"
#include "../resources/resource.h"
#include <sqlite3.h>
#include <string.h>

/**
 * @brief Quy đổi một hành động nghiệp vụ sang bitmask quyền yêu cầu (`PERM_R`/`PERM_W`/`PERM_X`).
 *
 * @param[in] action  Hành động cần kiểm tra quyền.
 * @return Bitmask quyền cần thiết (1..7), hoặc 0 nếu hành động không hợp lệ.
 */
static int action_perm(Action action) {
    switch (action) {
    case ACTION_READ:
    case ACTION_COPY:
        return PERM_R;
    case ACTION_TRAVERSE:
        return PERM_X;
    case ACTION_LIST:
        return PERM_R | PERM_X;
    case ACTION_CREATE:
        return PERM_W | PERM_X;
    case ACTION_WRITE:
    case ACTION_RENAME:
    case ACTION_DELETE:
    case ACTION_MOVE:
    case ACTION_SHARE:
        return PERM_W;
    default:
        return 0;
    }
}

/**
 * @brief Kiểm tra quyền trực tiếp của `user` tại đúng một tài nguyên (Owner / PRIVATE / PUBLIC / SHARED).
 *
 * @param[in] user  ID người dùng cần kiểm tra.
 * @param[in] res   Metadata của tài nguyên đích.
 * @param[in] need  Bitmask quyền tối thiểu cần có.
 * @return RESULT_OK nếu đủ quyền; FORBIDDEN nếu từ chối; IO_ERROR nếu truy vấn bảng `acl` lỗi.
 */
static Result check_one(int64_t user, const Resource *res, int need) {
    if (res->owner_id == user) {
        return RESULT_OK;
    }
    if (res->visibility == PRIVATE) {
        return FORBIDDEN;
    }
    if (res->visibility == PUBLIC) {
        int have = (res->kind == RESOURCE_DIR) ? (PERM_R | PERM_X) : PERM_R;
        return ((have & need) == need) ? RESULT_OK : FORBIDDEN;
    }

    /* SHARED: đọc cột permissions trong bảng `acl`. */
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT permissions FROM acl WHERE resource_id = ? AND user_id = ?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, res->id);
    sqlite3_bind_int64(stmt, 2, user);

    int have = 0;
    int step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) {
        have = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    if (step != SQLITE_ROW && step != SQLITE_DONE) return IO_ERROR;
    return ((have & need) == need) ? RESULT_OK : FORBIDDEN;
}

/**
 * @brief Kiểm tra `user_id` có quyền thực hiện `action` trên `resource_id` hay không.
 *
 * Áp dụng quy tắc: RENAME/DELETE/MOVE/SHARE yêu cầu là owner; kiểm tra quyền tại tài nguyên đích
 * rồi đi ngược chuỗi thư mục cha kiểm quyền duyệt `PERM_X` cho tới root riêng hoặc điểm mount
 * `SHARED`/`PUBLIC` trực tiếp của người khác.
 *
 * @param[in] user_id      ID người dùng đang yêu cầu thao tác.
 * @param[in] resource_id  ID tài nguyên đích.
 * @param[in] action       Hành động cần xác minh quyền.
 * @return RESULT_OK nếu được phép; FORBIDDEN nếu không đủ quyền; NOT_FOUND hoặc IO_ERROR khi lỗi DB.
 */
Result acl_can(int64_t user_id, int64_t resource_id, Action action) {
    Resource res;
    Result r = resource_get(resource_id, &res);
    if (r != RESULT_OK) {
        return r;
    }

    /* RENAME / DELETE / MOVE / SHARE chỉ chủ sở hữu (owner) mới được làm. */
    if ((action == ACTION_RENAME || action == ACTION_DELETE || action == ACTION_MOVE ||
         action == ACTION_SHARE) &&
        res.owner_id != user_id) {
        return FORBIDDEN;
    }

    int need = action_perm(action);
    if (need == 0) {
        return FORBIDDEN;
    }

    /* 1. Kiểm tra quyền ngay tại tài nguyên đích. */
    r = check_one(user_id, &res, need);
    if (r != RESULT_OK) {
        return r;
    }

    /* Root của mình hoặc mục SHARED/PUBLIC trực tiếp của người khác -> cho phép luôn. */
    if ((res.parent_id == 0 && res.owner_id == user_id) ||
        (res.owner_id != user_id && res.visibility != PRIVATE)) {
        return RESULT_OK;
    }

    /* 2. Đi ngược chuỗi thư mục cha kiểm tra quyền duyệt (PERM_X). */
    int64_t cur = res.parent_id;
    while (cur > 0) {
        Resource parent;
        r = resource_get(cur, &parent);
        if (r != RESULT_OK) {
            return r;
        }
        r = check_one(user_id, &parent, PERM_X);
        if (r != RESULT_OK) {
            return r;
        }
        if ((parent.owner_id == user_id && parent.parent_id == 0) ||
            (parent.owner_id != user_id && parent.visibility != PRIVATE)) {
            return RESULT_OK;
        }
        cur = parent.parent_id;
    }
    return FORBIDDEN;
}

/**
 * @brief Đổi chế độ chia sẻ của một tài nguyên. Chuyển sang PRIVATE thì xóa luôn ACL cũ.
 *
 * @param[in] resource_id  ID tài nguyên.
 * @param[in] visibility   Chuỗi "PRIVATE", "SHARED" hoặc "PUBLIC" đã được handler kiểm tra.
 * @return RESULT_OK hoặc IO_ERROR.
 */
Result acl_set_visibility(int64_t resource_id, const char *visibility) {
    sqlite3_stmt *stmt = db_prepare("UPDATE resources SET visibility = ? WHERE id = ?");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_text(stmt, 1, visibility, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, resource_id);
    Result r = db_finish_write(stmt);
    if (r != RESULT_OK || strcmp(visibility, "PRIVATE") != 0) return r;

    stmt = db_prepare("DELETE FROM acl WHERE resource_id = ?");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, resource_id);
    return db_finish_write(stmt);
}

/**
 * @brief Cấp (hoặc ghi đè) quyền r/w/x cho một user và chuyển tài nguyên sang SHARED.
 *
 * @param[in] resource_id  ID tài nguyên.
 * @param[in] user_id      ID người được cấp quyền.
 * @param[in] permissions  Bitmask 1..7 (r=4, w=2, x=1).
 * @return RESULT_OK hoặc IO_ERROR.
 */
Result acl_grant(int64_t resource_id, int64_t user_id, int permissions) {
    sqlite3_stmt *stmt =
        db_prepare("INSERT OR REPLACE INTO acl(resource_id, user_id, permissions) VALUES(?, ?, ?)");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, resource_id);
    sqlite3_bind_int64(stmt, 2, user_id);
    sqlite3_bind_int(stmt, 3, permissions);
    Result r = db_finish_write(stmt);
    if (r != RESULT_OK) return r;
    return acl_set_visibility(resource_id, "SHARED");
}

/**
 * @brief Thu hồi toàn bộ quyền của một user trên một tài nguyên.
 *
 * @param[in] resource_id  ID tài nguyên.
 * @param[in] user_id      ID người bị thu hồi quyền.
 * @return RESULT_OK (kể cả khi user chưa từng được cấp) hoặc IO_ERROR.
 */
Result acl_revoke(int64_t resource_id, int64_t user_id) {
    sqlite3_stmt *stmt = db_prepare("DELETE FROM acl WHERE resource_id = ? AND user_id = ?");
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, resource_id);
    sqlite3_bind_int64(stmt, 2, user_id);
    return db_finish_write(stmt);
}
