#include "resource.h"
#include "../database/db.h"
#include "locks.h"
#include "storage.h"
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Kiểm tra tên file/thư mục hợp lệ (1..255 byte, không là `.`/`..`, không chứa `/`, `\`, control).
 *
 * @param[in] name  Chuỗi tên cần kiểm tra (có thể NULL).
 * @return 1 nếu tên hợp lệ; 0 nếu không hợp lệ.
 */
int resource_valid_name(const char *name) {
    if (name == NULL) {
        return 0;
    }
    size_t len = strlen(name);
    if (len == 0 || len > 255 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    if (strchr(name, '/') != NULL || strchr(name, '\\') != NULL) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (ch < 32 || ch == 127) return 0;
    }
    return 1;
}

/**
 * @brief Đọc 9 cột cố định từ kết quả truy vấn bảng `resources` vào struct `Resource`.
 *
 * @param[in]  stmt  Statement SQLite đang đứng tại một dòng `SQLITE_ROW`.
 * @param[out] out   Struct nhận dữ liệu đã sao chép (thuộc caller).
 */
static void read_row(sqlite3_stmt *stmt, Resource *out) {
    memset(out, 0, sizeof(*out));
    out->id = sqlite3_column_int64(stmt, 0);
    out->owner_id = sqlite3_column_int64(stmt, 1);
    out->parent_id = sqlite3_column_int64(stmt, 2); /* NULL trong SQLite đọc ra 0 (thư mục root). */

    const char *name = (const char *)sqlite3_column_text(stmt, 3);
    const char *kind = (const char *)sqlite3_column_text(stmt, 4);
    const char *vis = (const char *)sqlite3_column_text(stmt, 5);
    const char *key = (const char *)sqlite3_column_text(stmt, 7);
    const char *hash = (const char *)sqlite3_column_text(stmt, 8);

    if (name) snprintf(out->name, sizeof(out->name), "%s", name);
    out->kind = (kind && strcmp(kind, "DIR") == 0) ? RESOURCE_DIR : RESOURCE_FILE;
    if (vis && strcmp(vis, "PUBLIC") == 0) out->visibility = PUBLIC;
    else if (vis && strcmp(vis, "SHARED") == 0) out->visibility = SHARED;
    else out->visibility = PRIVATE;

    out->size = (uint64_t)sqlite3_column_int64(stmt, 6);
    if (key) snprintf(out->storage_key, sizeof(out->storage_key), "%s", key);
    if (hash) snprintf(out->sha256, sizeof(out->sha256), "%s", hash);
}

/**
 * @brief Tra cứu metadata của một tài nguyên theo ID trong bảng `resources`.
 *
 * @param[in]  id   ID tài nguyên dương cần đọc.
 * @param[out] out  Struct nhận metadata nếu tìm thấy (thuộc caller).
 * @return RESULT_OK khi tìm thấy; BAD_REQUEST nếu tham số sai; NOT_FOUND nếu không có; IO_ERROR nếu lỗi DB.
 */
Result resource_get(int64_t id, Resource *out) {
    if (id <= 0 || out == NULL) {
        return BAD_REQUEST;
    }
    const char *sql =
        "SELECT id, owner_id, parent_id, name, kind, visibility, size, storage_key, sha256 "
        "FROM resources WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);

    int step = sqlite3_step(stmt);
    Result r = IO_ERROR;
    if (step == SQLITE_ROW) {
        read_row(stmt, out);
        r = RESULT_OK;
    } else if (step == SQLITE_DONE) {
        r = NOT_FOUND;
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Liệt kê tối đa `limit` mục con của `parent_id` có `id > after_id` theo thứ tự ID tăng dần.
 *
 * Dùng `LIMIT limit + 1` để biết còn trang tiếp theo; gọi `visit()` cho từng mục.
 *
 * @param[in]     parent_id      ID thư mục cha cần liệt kê.
 * @param[in]     after_id       Con trỏ ID trang trước (0 cho trang đầu).
 * @param[in]     limit          Số mục tối đa trong trang.
 * @param[in]     visit          Callback xử lý từng mục con (trả < 0 để dừng lỗi).
 * @param[in,out] context        Ngữ cảnh truyền vào `visit`.
 * @param[out]    next_after_id  Nhận ID cuối đã xét nếu còn trang sau, hoặc 0 khi hết (thuộc caller).
 * @return RESULT_OK khi đọc xong trang; IO_ERROR nếu truy vấn SQLite hoặc callback lỗi.
 */
Result resource_list(int64_t parent_id, int64_t after_id, int limit, ResourceVisit visit,
                     void *context, int64_t *next_after_id) {
    *next_after_id = 0;

    /* Lấy limit + 1 dòng để biết còn trang tiếp theo hay không. */
    const char *sql =
        "SELECT id, owner_id, parent_id, name, kind, visibility, size, storage_key, sha256 "
        "FROM resources WHERE parent_id = ? AND id > ? ORDER BY id LIMIT ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_int64(stmt, 2, after_id);
    sqlite3_bind_int(stmt, 3, limit + 1);

    int count = 0;
    int step = SQLITE_DONE;
    Result r = RESULT_OK;

    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == limit) {
            break; /* Còn ít nhất 1 dòng nữa -> giữ nguyên *next_after_id cho trang sau. */
        }
        Resource item;
        read_row(stmt, &item);
        if (visit(&item, context) < 0) {
            r = IO_ERROR;
            break;
        }
        *next_after_id = item.id;
        count++;
    }
    if (step == SQLITE_DONE) {
        *next_after_id = 0; /* Đã quét hết bảng -> không còn trang sau. */
    } else if (step != SQLITE_ROW && r == RESULT_OK) {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Tạo thư mục con mới (`DIR`, `PRIVATE`) dưới `parent_id` trong SQLite.
 *
 * @param[in]  owner_id   ID người sở hữu thư mục mới.
 * @param[in]  parent_id  ID thư mục cha đích.
 * @param[in]  name       Tên thư mục hợp lệ.
 * @param[out] id         Con trỏ nhận ID vừa tạo khi thành công (thuộc caller).
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, CONFLICT (trùng tên) hoặc IO_ERROR.
 */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id) {
    if (!resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) return r;
    if (parent.kind != RESOURCE_DIR) return BAD_REQUEST;

    const char *sql = "INSERT INTO resources(owner_id, parent_id, name, kind, visibility) "
                      "VALUES(?, ?, ?, 'DIR', 'PRIVATE')";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, owner_id);
    sqlite3_bind_int64(stmt, 2, parent_id);
    sqlite3_bind_text(stmt, 3, name, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        *id = sqlite3_last_insert_rowid(db_handle());
        r = RESULT_OK;
    } else if (step == SQLITE_CONSTRAINT) {
        r = CONFLICT; /* Trùng tên trong cùng thư mục cha. */
    } else {
        r = IO_ERROR;
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Đổi tên tài nguyên trong bảng `resources` (cấm đổi tên root, không đụng blob trên đĩa).
 *
 * @param[in] id    ID tài nguyên cần đổi tên.
 * @param[in] name  Tên mới hợp lệ.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, FORBIDDEN (nếu là root), CONFLICT hoặc IO_ERROR.
 */
Result resource_rename(int64_t id, const char *name) {
    if (!resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    Resource cur;
    Result r = resource_get(id, &cur);
    if (r != RESULT_OK) return r;
    if (cur.parent_id == 0) return FORBIDDEN; /* Cấm đổi tên root. */

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "UPDATE resources SET name = ? WHERE id = ?", -1, &stmt,
                           NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, id);

    int step = sqlite3_step(stmt);
    r = (step == SQLITE_DONE) ? RESULT_OK : (step == SQLITE_CONSTRAINT) ? CONFLICT : IO_ERROR;
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Kiểm tra tên chưa tồn tại trong thư mục cha trên SQLite rồi đặt chỗ tên trong RAM.
 *
 * @param[in] parent_id  ID thư mục cha đích.
 * @param[in] name       Tên tài nguyên muốn tạo/đổi/di chuyển tới.
 * @param[in] client_id  Chỉ số slot client giữ đặt chỗ.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, CONFLICT (đã tồn tại/đã đặt chỗ), BUSY hoặc IO_ERROR.
 */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id) {
    if (!resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) return r;
    if (parent.kind != RESOURCE_DIR) return BAD_REQUEST;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "SELECT 1 FROM resources WHERE parent_id = ? AND name = ?",
                           -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) {
        return CONFLICT;
    }
    if (step != SQLITE_DONE) return IO_ERROR;
    return reservation_acquire(parent_id, name, client_id);
}

/**
 * @brief Ghi metadata FILE mới vào SQLite sau khi blob đã commit rồi nhả đặt chỗ tên.
 *
 * Yêu cầu `in->client_id` đang sở hữu đặt chỗ `(in->parent_id, in->name)`.
 *
 * @param[in]  in           Thông tin file đã kiểm tra size/SHA-256 (mượn chuỗi trong lời gọi).
 * @param[out] resource_id  Con trỏ nhận ID dòng FILE vừa chèn (thuộc caller).
 * @return RESULT_OK, BAD_REQUEST, CONFLICT hoặc IO_ERROR.
 */
Result resource_commit_upload(const UploadCommit *in, int64_t *resource_id) {
    if (in == NULL || resource_id == NULL || !resource_valid_name(in->name) ||
        !reservation_owned(in->parent_id, in->name, in->client_id)) {
        return BAD_REQUEST;
    }

    const char *sql =
        "INSERT INTO resources(owner_id, parent_id, name, kind, visibility, size, storage_key, sha256) "
        "VALUES(?, ?, ?, 'FILE', 'PRIVATE', ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, in->owner_id);
    sqlite3_bind_int64(stmt, 2, in->parent_id);
    sqlite3_bind_text(stmt, 3, in->name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)in->size);
    sqlite3_bind_text(stmt, 5, in->storage_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, in->sha256, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    Result r = (step == SQLITE_DONE) ? RESULT_OK : (step == SQLITE_CONSTRAINT) ? CONFLICT : IO_ERROR;
    if (r == RESULT_OK) {
        *resource_id = sqlite3_last_insert_rowid(db_handle());
        reservation_release(in->parent_id, in->name, in->client_id);
    }
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Kiểm tra `node_id` có trùng với `root_id` hoặc nằm trong cây con của `root_id` không.
 *
 * Đi ngược chuỗi `parent_id` từ `node_id` lên tới gốc.
 *
 * @param[in]  node_id  ID nút bắt đầu kiểm tra.
 * @param[in]  root_id  ID nút tổ tiên nghi vấn.
 * @param[out] inside   Nhận 1 nếu `node_id` thuộc cây `root_id`, ngược lại 0 (thuộc caller).
 * @return RESULT_OK khi kiểm tra xong; NOT_FOUND hoặc IO_ERROR nếu đọc cha trong DB lỗi.
 */
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside) {
    *inside = 0;
    int64_t cur = node_id;
    while (cur > 0) {
        if (cur == root_id) {
            *inside = 1;
            return RESULT_OK;
        }
        Resource res;
        Result r = resource_get(cur, &res);
        if (r != RESULT_OK) {
            return r;
        }
        cur = res.parent_id;
    }
    return RESULT_OK;
}

/**
 * @brief Cập nhật `parent_id` của tài nguyên sang thư mục đích (cấm move root và cấm tạo chu trình).
 *
 * @param[in] id              ID tài nguyên cần di chuyển.
 * @param[in] destination_id  ID thư mục cha đích.
 * @return RESULT_OK, BAD_REQUEST (đích không phải DIR hoặc tạo cycle), FORBIDDEN (root),
 *         NOT_FOUND, CONFLICT hoặc IO_ERROR.
 */
Result resource_move(int64_t id, int64_t destination_id) {
    Resource src, dst;
    Result r = resource_get(id, &src);
    if (r != RESULT_OK) return r;
    r = resource_get(destination_id, &dst);
    if (r != RESULT_OK) return r;

    if (src.parent_id == 0) return FORBIDDEN;
    if (dst.kind != RESOURCE_DIR) return BAD_REQUEST;

    /* Chống chu trình: không cho di chuyển thư mục vào chính nó hoặc con cháu của nó. */
    int cycle = 0;
    r = resource_is_descendant(destination_id, id, &cycle);
    if (r != RESULT_OK) return r;
    if (cycle) return BAD_REQUEST;

    if (src.parent_id == destination_id) {
        return RESULT_OK;
    }

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "UPDATE resources SET parent_id = ? WHERE id = ?", -1,
                           &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, destination_id);
    sqlite3_bind_int64(stmt, 2, id);

    int step = sqlite3_step(stmt);
    r = (step == SQLITE_DONE) ? RESULT_OK : (step == SQLITE_CONSTRAINT) ? CONFLICT : IO_ERROR;
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Xóa một FILE (metadata + blob) hoặc một DIR rỗng (còn con trả `CONFLICT`).
 *
 * @param[in] id  ID tài nguyên cần xóa (không được là root).
 * @return RESULT_OK, NOT_FOUND, FORBIDDEN (root), CONFLICT (thư mục còn con) hoặc IO_ERROR.
 */
Result resource_delete(int64_t id) {
    Resource res;
    Result r = resource_get(id, &res);
    if (r != RESULT_OK) return r;
    if (res.parent_id == 0) return FORBIDDEN; /* Cấm xóa root. */

    /* Nếu là thư mục -> kiểm tra phải rỗng mới cho xóa. */
    if (res.kind == RESOURCE_DIR) {
        sqlite3_stmt *chk = NULL;
        if (sqlite3_prepare_v2(db_handle(), "SELECT 1 FROM resources WHERE parent_id = ? LIMIT 1",
                               -1, &chk, NULL) != SQLITE_OK) {
            return IO_ERROR;
        }
        sqlite3_bind_int64(chk, 1, id);
        int check_step = sqlite3_step(chk);
        sqlite3_finalize(chk);
        if (check_step == SQLITE_ROW) return CONFLICT;
        if (check_step != SQLITE_DONE) return IO_ERROR;
    }

    /* Xóa dòng metadata trong bảng `resources`. */
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "DELETE FROM resources WHERE id = ?", -1, &stmt, NULL) !=
        SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* Nếu là file -> xóa luôn file vật lý `.bin` trên đĩa. */
    if (res.kind == RESOURCE_FILE && res.storage_key[0] != '\0') {
        Result removed = storage_remove_blob(res.storage_key);
        if (removed != RESULT_OK && removed != NOT_FOUND) return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief Xóa toàn bộ cây trong `tree`: xóa metadata con trước cha trong 1 transaction rồi unlink blob.
 *
 * Caller phải kiểm tra quyền và trạng thái bận của toàn bộ cây trước khi gọi.
 * Nếu SQLite đã COMMIT nhưng có blob xóa lỗi, vẫn tiếp tục dọn các blob còn lại rồi trả `IO_ERROR`.
 *
 * @param[in] tree  Snapshot cây cha-trước-con (phần tử 0 không được là root).
 * @return RESULT_OK nếu xóa sạch metadata và blob; FORBIDDEN nếu snapshot không hợp lệ/là root;
 *         IO_ERROR nếu transaction lỗi (đã ROLLBACK) hoặc unlink blob thất bại sau COMMIT.
 */
Result resource_delete_tree(const TreeSnapshot *tree) {
    if (tree == NULL || tree->count < 1 || tree->entries[0].resource.parent_id == 0) {
        return FORBIDDEN;
    }
    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return IO_ERROR;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "DELETE FROM resources WHERE id=?", -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    Result r = RESULT_OK;
    for (int i = tree->count - 1; i >= 0; --i) {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        if (sqlite3_bind_int64(stmt, 1, tree->entries[i].resource.id) != SQLITE_OK ||
            sqlite3_step(stmt) != SQLITE_DONE) {
            r = IO_ERROR;
            break;
        }
    }
    sqlite3_finalize(stmt);
    if (r == RESULT_OK && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) r = IO_ERROR;
    if (r != RESULT_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return r;
    }

    /* SQLite đã chốt: xóa blob trực tiếp; tiếp tục dọn khi một unlink lỗi. */
    for (int i = 0; i < tree->count; ++i) {
        const Resource *item = &tree->entries[i].resource;
        if (item->kind != RESOURCE_FILE || item->storage_key[0] == '\0') continue;
        Result removed = storage_remove_blob(item->storage_key);
        if (removed != RESULT_OK && removed != NOT_FOUND) r = IO_ERROR;
    }
    return r;
}
