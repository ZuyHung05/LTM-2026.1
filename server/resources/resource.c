#include "resource.h"
#include "../database/db.h"
#include "locks.h"
#include "storage.h"
#include <limits.h>
static int fatal_storage_error;

/** @brief Báo vòng lặp dừng phục vụ khi blob không thể phục hồi sau ROLLBACK. */
int resource_has_fatal_storage_error(void) { return fatal_storage_error; }
#include <sqlite3.h>
#include <stdint.h>
#include <string.h>

/**
 * @brief Kiểm tên logic trước khi lưu DB: tránh tên đường dẫn và tên không hiển thị.
 * name mượn; trả 1 hợp lệ, 0 nếu NULL, quá dài hoặc có ký tự cấm.
 * @param[in] name tên logic mượn từ caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
int resource_valid_name(const char *name) {
    if (!name) {
        return 0;
    }
    size_t n = strlen(name);
    if (n == 0 || n > 255 || !strcmp(name, ".") || !strcmp(name, "..")) {
        return 0;
    }
    size_t i = 0;
    while (i < n) {
        unsigned char ch = (unsigned char)name[i++];
        if (ch < 32 || ch == 127 || ch == '/' || ch == '\\') {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Chép một hàng SQLite vào struct do caller sở hữu; chỉ gọi với SQLITE_ROW.
 * Trả OK, IO_ERROR nếu dữ liệu không hợp lệ hoặc vượt buffer.
 * @param[in] s statement SQLite.
 * @param[out] r vùng Resource thuộc caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
static Result read_row(sqlite3_stmt *s, Resource *r) {
    const unsigned char *name = sqlite3_column_text(s, 3);
    const unsigned char *kind = sqlite3_column_text(s, 4);
    const unsigned char *visibility = sqlite3_column_text(s, 5);
    const unsigned char *key = sqlite3_column_text(s, 7);
    const unsigned char *hash = sqlite3_column_text(s, 8);
    if (!name || !kind || !visibility || strlen((const char *)name) > 255 ||
        (key && strlen((const char *)key) > 64) || (hash && strlen((const char *)hash) > 64)) {
        return IO_ERROR;
    }
    memset(r, 0, sizeof(*r));
    r->id = sqlite3_column_int64(s, 0);
    r->owner_id = sqlite3_column_int64(s, 1);
    r->parent_id = sqlite3_column_int64(s, 2);
    strcpy(r->name, (const char *)name);
    if (strcmp((const char *)kind, "DIR") == 0) {
        r->kind = RESOURCE_DIR;
    } else if (strcmp((const char *)kind, "FILE") == 0) {
        r->kind = RESOURCE_FILE;
    } else {
        return IO_ERROR;
    }
    if (strcmp((const char *)visibility, "PUBLIC") == 0) {
        r->visibility = PUBLIC;
    } else if (strcmp((const char *)visibility, "SHARED") == 0) {
        r->visibility = SHARED;
    } else if (strcmp((const char *)visibility, "PRIVATE") == 0) {
        r->visibility = PRIVATE;
    } else {
        return IO_ERROR;
    }
    r->size = (uint64_t)sqlite3_column_int64(s, 6);
    if (key) {
        strcpy(r->storage_key, (const char *)key);
    }
    if (hash) {
        strcpy(r->sha256, (const char *)hash);
    }
    return RESULT_OK;
}

/**
 * @brief Tra resource theo id; out thuộc caller và chỉ có giá trị khi OK.
 * Trả BAD_REQUEST với id/out sai, NOT_FOUND nếu vắng, IO_ERROR khi SQLite lỗi.
 * @param[in] id ID tài nguyên.
 * @param[out] out vùng kết quả thuộc caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_get(int64_t id, Resource *out) {
    if (id <= 0 || !out) {
        return BAD_REQUEST;
    }
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT id,owner_id,parent_id,name,kind,visibility,size,storage_key,sha256 "
                      "FROM resources WHERE id=?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &s, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(s, 1, id);
    int step = sqlite3_step(s);
    Result r = step == SQLITE_ROW ? read_row(s, out) : step == SQLITE_DONE ? NOT_FOUND : IO_ERROR;
    sqlite3_finalize(s);
    return r;
}

/**
 * @brief Duyệt một trang theo id tăng dần; callback chỉ mượn từng bản sao trong lời gọi.
 * next_after_id là id cuối đã xét hoặc 0 khi hết; trả lỗi DB/callback.
 * @param[in] parent_id ID thư mục cha.
 * @param[in] after_id cursor cũ.
 * @param[in] limit số hàng tối đa.
 * @param[in] visit callback xử lý item.
 * @param[in] context ngữ cảnh callback.
 * @param[out] next_after_id nơi nhận cursor mới.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_list(int64_t parent_id, int64_t after_id, int limit, ResourceVisit visit,
                     void *context, int64_t *next_after_id) {
    if (parent_id <= 0 || after_id < 0 || limit < 1 || limit > 100 || !visit || !next_after_id) {
        return BAD_REQUEST;
    }
    *next_after_id = 0;
    /* Bước 1: chỉ lấy tối đa limit+1 hàng để biết có trang kế tiếp. */
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT id,owner_id,parent_id,name,kind,visibility,size,storage_key,sha256 "
                      "FROM resources WHERE parent_id=? AND id>? ORDER BY id LIMIT ?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &s, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(s, 1, parent_id);
    sqlite3_bind_int64(s, 2, after_id);
    sqlite3_bind_int(s, 3, limit + 1);
    int count = 0, step = SQLITE_DONE;
    Result r = RESULT_OK;
    /* Bước 2: callback quyết định item hiển thị; cursor theo hàng đã xét,
     * kể cả hàng bị ACL lọc, để trang sau không lặp. */
    while ((step = sqlite3_step(s)) == SQLITE_ROW) {
        if (count == limit) {
            break;
        }
        Resource item;
        r = read_row(s, &item);
        if (r != RESULT_OK) {
            break;
        }
        int visited = visit(&item, context);
        if (visited < 0) {
            r = IO_ERROR;
            break;
        }
        if (visited > 0) {
            break;
        }
        *next_after_id = item.id;
        count++;
    }
    if (step != SQLITE_DONE && step != SQLITE_ROW) {
        r = IO_ERROR;
    }
    if (step == SQLITE_DONE) {
        *next_after_id = 0;
    }
    /* Bước 3: giải phóng statement trên cả đường thành công và lỗi. */
    sqlite3_finalize(s);
    return r;
}

/**
 * @brief Tạo DIR dưới parent đã được caller kiểm quyền; id thuộc caller.
 * Kiểm parent và tên lần nữa; trả NOT_FOUND/BAD_REQUEST/CONFLICT/IO_ERROR.
 * @param[in] owner_id ID người sở hữu.
 * @param[in] parent_id ID thư mục cha.
 * @param[in] name tên logic mượn từ caller.
 * @param[in] id ID tài nguyên.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id) {
    if (owner_id <= 0 || !id || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    /* Bước 1: xác nhận parent là thư mục; quyền do caller đã kiểm. */
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    /* Bước 2: INSERT một statement nguyên tử; constraint DB chặn tên trùng. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db_handle(),
                           "INSERT INTO resources(owner_id,parent_id,name,kind,visibility) "
                           "VALUES(?,?,?,'DIR','PRIVATE')",
                           -1, &s, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(s, 1, owner_id);
    sqlite3_bind_int64(s, 2, parent_id);
    sqlite3_bind_text(s, 3, name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(s);
    r = step == SQLITE_DONE ? RESULT_OK : step == SQLITE_CONSTRAINT ? CONFLICT : IO_ERROR;
    if (r == RESULT_OK) {
        *id = sqlite3_last_insert_rowid(db_handle());
    }
    sqlite3_finalize(s);
    return r;
}

/**
 * @brief Đổi tên metadata sau khi caller kiểm owner/cha/lock; không đổi blob.
 * Trả BAD_REQUEST/NOT_FOUND/CONFLICT/IO_ERROR hoặc OK.
 * @param[in] id ID tài nguyên.
 * @param[in] name tên logic mượn từ caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_rename(int64_t id, const char *name) {
    if (id <= 0 || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    /* Bước 1: chặn root theo parent_id NULL. */
    Resource current;
    Result r = resource_get(id, &current);
    if (r != RESULT_OK) {
        return r;
    }
    if (current.parent_id == 0) {
        return FORBIDDEN;
    }
    /* Bước 2: chỉ cập nhật tên logic; storage key/blob giữ nguyên. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db_handle(), "UPDATE resources SET name=? WHERE id=?", -1, &s, NULL) !=
        SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(s, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 2, id);
    int step = sqlite3_step(s);
    r = step == SQLITE_DONE ? RESULT_OK : step == SQLITE_CONSTRAINT ? CONFLICT : IO_ERROR;
    sqlite3_finalize(s);
    return r;
}

/**
 * @brief Reserve tên trước upload; client_id là slot đang hoạt động.
 * Trả OK/CONFLICT/NOT_FOUND/BAD_REQUEST/IO_ERROR; release ở cleanup.
 * @param[in] parent_id ID thư mục cha.
 * @param[in] name tên logic mượn từ caller.
 * @param[in] client_id slot client.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id) {
    if (parent_id <= 0 || client_id < 0 || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    /* Bước 1: kiểm parent và tên trước khi giữ reservation trong RAM. */
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    /* Bước 2: DB kiểm tên đã commit; bảng RAM kiểm transfer chưa commit. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db_handle(), "SELECT 1 FROM resources WHERE parent_id=? AND name=?", -1,
                           &s, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(s, 1, parent_id);
    sqlite3_bind_text(s, 2, name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(s);
    sqlite3_finalize(s);
    if (step == SQLITE_ROW) {
        return CONFLICT;
    }
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return reservation_acquire(parent_id, name, client_id);
}

/**
 * @brief Ghi metadata file sau khi transfer đã kiểm byte/hash và commit blob.
 * input/chuỗi mượn, id thuộc caller; lỗi giữ reservation để caller cleanup.
 * @param[in] input metadata upload mượn từ caller.
 * @param[out] resource_id nơi ghi ID mới.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result resource_commit_upload(const UploadCommit *input, int64_t *resource_id) {
    if (!input || !resource_id || input->owner_id <= 0 || input->parent_id <= 0 ||
        input->size > INT64_MAX || !resource_valid_name(input->name) || !input->storage_key ||
        strlen(input->storage_key) != 64 || !input->sha256 || strlen(input->sha256) != 64 ||
        !reservation_owned(input->parent_id, input->name, input->client_id)) {
        return BAD_REQUEST;
    }
    /* Bước 1: reservation phải còn thuộc transfer gọi; parent phải là DIR. */
    Resource parent;
    Result r = resource_get(input->parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    /* Bước 2: INSERT metadata bằng một statement nguyên tử. Blob đã được
     * caller commit; caller xóa blob nếu bước này lỗi. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db_handle(),
                           "INSERT INTO "
                           "resources(owner_id,parent_id,name,kind,visibility,size,storage_key,"
                           "sha256) VALUES(?,?,?,'FILE','PRIVATE',?,?,?)",
                           -1, &s, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(s, 1, input->owner_id);
    sqlite3_bind_int64(s, 2, input->parent_id);
    sqlite3_bind_text(s, 3, input->name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 4, (sqlite3_int64)input->size);
    sqlite3_bind_text(s, 5, input->storage_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(s, 6, input->sha256, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(s);
    r = step == SQLITE_DONE ? RESULT_OK : step == SQLITE_CONSTRAINT ? CONFLICT : IO_ERROR;
    if (r == RESULT_OK) {
        *resource_id = sqlite3_last_insert_rowid(db_handle());
    }
    sqlite3_finalize(s);
    /* Bước 3: chỉ giải phóng reservation sau khi DB đã có file hoàn chỉnh. */
    if (r == RESULT_OK) {
        reservation_release(input->parent_id, input->name, input->client_id);
    }
    return r;
}

/**
 * @brief Kiểm node nằm trong cây root bằng cách đi lên các parent_id.
 * @param[in] node_id ID cần kiểm.
 * @param[in] root_id Gốc cây, bản thân root cũng được tính.
 * @param[out] inside 1 nếu thuộc cây, 0 nếu không.
 * @return RESULT_OK, NOT_FOUND nếu chuỗi cha hỏng, BAD_REQUEST nếu input sai,
 *         IO_ERROR khi truy vấn SQLite lỗi.
 */
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside) {
    if (node_id <= 0 || root_id <= 0 || inside == NULL) {
        return BAD_REQUEST;
    }
    *inside = 0;
    int64_t current = node_id;
    while (current > 0) {
        if (current == root_id) {
            *inside = 1;
            return RESULT_OK;
        }
        Resource resource;
        Result result = resource_get(current, &resource);
        if (result != RESULT_OK) {
            return result;
        }
        current = resource.parent_id;
    }
    return RESULT_OK;
}

/**
 * @brief Chuyển parent_id của resource trong SQLite, giữ nguyên blob và ID.
 * Caller đã kiểm ACL, cycle, lock và reservation. Constraint DB chặn tên trùng.
 * @param[in] id ID nguồn khác root.
 * @param[in] destination_id ID thư mục đích.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, CONFLICT hoặc IO_ERROR.
 */
Result resource_move(int64_t id, int64_t destination_id) {
    Resource source, destination;
    Result result = resource_get(id, &source);
    if (result != RESULT_OK) {
        return result;
    }
    result = resource_get(destination_id, &destination);
    if (result != RESULT_OK) {
        return result;
    }
    if (source.parent_id == 0) {
        return FORBIDDEN;
    }
    if (destination.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    int cycle = 0;
    result = resource_is_descendant(destination_id, id, &cycle);
    if (result != RESULT_OK) {
        return result;
    }
    if (cycle) {
        return BAD_REQUEST;
    }
    if (source.parent_id == destination_id) {
        return RESULT_OK;
    }

    /* Một UPDATE là statement nguyên tử của SQLite; khóa/tên và chu trình đã
     * được caller kiểm trước, constraint DB là chốt chặn cuối cho tên trùng. */
    sqlite3_stmt *statement = NULL;
    const char *sql = "UPDATE resources SET parent_id=? WHERE id=?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(statement, 1, destination_id);
    sqlite3_bind_int64(statement, 2, id);
    int step = sqlite3_step(statement);
    result = step == SQLITE_DONE                                 ? RESULT_OK
             : sqlite3_errcode(db_handle()) == SQLITE_CONSTRAINT ? CONFLICT
                                                                 : IO_ERROR;
    sqlite3_finalize(statement);
    return result;
}

/**
 * @brief Xóa file hoặc thư mục rỗng; chuyển blob vào trash trước COMMIT.
 * Caller đã kiểm ACL và BUSY. Transaction bảo đảm metadata không tham chiếu
 * blob đã mất; trash còn sau COMMIT sẽ được dọn ở lần khởi động sau.
 * @param[in] id ID tài nguyên khác root.
 * @param[out] cleanup_pending 1 nếu metadata đã xóa nhưng trash chưa dọn.
 * @return RESULT_OK, FORBIDDEN, CONFLICT, NOT_FOUND hoặc IO_ERROR.
 */
Result resource_delete(int64_t id, int *cleanup_pending) {
    if (!cleanup_pending) {
        return BAD_REQUEST;
    }
    *cleanup_pending = 0;
    Resource resource;
    Result result = resource_get(id, &resource);
    if (result != RESULT_OK) {
        return result;
    }
    if (resource.parent_id == 0) {
        return FORBIDDEN;
    }

    /* BEGIN IMMEDIATE giữ một transaction ghi trong lúc kiểm thư mục rỗng,
     * chuyển blob và xóa metadata; rollback có thể phục hồi trạng thái cũ. */
    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_stmt *statement = NULL;
    if (resource.kind == RESOURCE_DIR) {
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM resources WHERE parent_id=? LIMIT 1", -1,
                               &statement, NULL) != SQLITE_OK) {
            goto rollback;
        }
        sqlite3_bind_int64(statement, 1, id);
        int step = sqlite3_step(statement);
        sqlite3_finalize(statement);
        statement = NULL;
        if (step == SQLITE_ROW) {
            result = CONFLICT;
            goto rollback;
        }
        if (step != SQLITE_DONE) {
            goto rollback;
        }
    } else {
        /* rename blob sang trash trước DELETE: metadata chưa commit thì vẫn
         * có đường phục hồi, kể cả khi SQLite trả lỗi. */
        result = storage_trash_blob(resource.storage_key);
        if (result != RESULT_OK) {
            goto rollback;
        }
    }
    if (sqlite3_prepare_v2(db, "DELETE FROM resources WHERE id=?", -1, &statement, NULL) !=
        SQLITE_OK) {
        goto restore;
    }
    sqlite3_bind_int64(statement, 1, id);
    int step = sqlite3_step(statement);
    sqlite3_finalize(statement);
    statement = NULL;
    if (step != SQLITE_DONE) {
        goto restore;
    }
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        goto restore;
    }
    /* Sau COMMIT mới unlink trash. Lỗi dọn rác không đổi kết quả xóa logic;
     * startup recovery sẽ xử lý và response báo cleanup_pending. */
    if (resource.kind == RESOURCE_FILE && storage_remove_trash(resource.storage_key) != RESULT_OK) {
        *cleanup_pending = 1;
    }
    return RESULT_OK;

restore:
    sqlite3_finalize(statement);
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (resource.kind == RESOURCE_FILE && storage_restore_blob(resource.storage_key) != RESULT_OK) {
        fatal_storage_error = 1;
        return IO_ERROR;
    }
    return IO_ERROR;
rollback:
    sqlite3_finalize(statement);
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return result == RESULT_OK ? IO_ERROR : result;
}
