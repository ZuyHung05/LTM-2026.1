/*
 * File và thư mục: CWD, LIST, MKDIR, RENAME, MOVE, DELETE.
 *
 * Cây thư mục chỉ tồn tại trong bảng `resources`: mỗi dòng là một file hoặc thư mục, cột parent_id
 * trỏ tới thư mục cha (NULL ở thư mục root). Trên đĩa chỉ có nội dung file, đặt tên ngẫu nhiên theo
 * storage_key. Vì vậy MKDIR, RENAME, MOVE chỉ là một câu SQL, không đụng tới đĩa.
 */
#include "resource.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
#include "locks.h"
#include "storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==================== 1. Đọc tài nguyên ==================== */

/**
 * @brief Kiểm tra tên file hoặc thư mục.
 *
 * @param[in] name  Tên cần kiểm tra, có thể NULL.
 * @return 1 nếu dài 1..255 byte, khác "." và "..", không có `/`, `\` hay ký tự điều khiển; 0 nếu không.
 */
int resource_valid_name(const char *name) {
    if (name == NULL || name[0] == '\0' || strlen(name) > 255) {
        return 0;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    for (size_t i = 0; name[i] != '\0'; ++i) {
        /* unsigned char để byte của chữ tiếng Việt (>= 128) không bị hiểu là số âm. */
        unsigned char ch = (unsigned char)name[i];
        if (ch == '/' || ch == '\\' || ch < 32 || ch == 127) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Đọc một file hoặc thư mục theo ID.
 *
 * @param[in]  id   ID cần đọc.
 * @param[out] out  Nhận metadata. Thư mục root có `parent_id` bằng 0.
 * @return RESULT_OK; NOT_FOUND nếu không có; IO_ERROR nếu SQLite lỗi.
 */
Result resource_get(int64_t id, Resource *out) {
    sqlite3_stmt *stmt = db_prepare("SELECT owner_id, parent_id, name, kind, visibility, size, "
                                    "storage_key, sha256 FROM resources WHERE id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);
    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        if (step == SQLITE_DONE) {
            return NOT_FOUND;
        }
        return IO_ERROR;
    }

    /* Chép từng cột ra struct. Phải chép trước finalize vì con trỏ column_text chỉ sống tới lúc đó. */
    memset(out, 0, sizeof(*out));
    out->id = id;
    out->owner_id = sqlite3_column_int64(stmt, 0);
    out->parent_id = sqlite3_column_int64(stmt, 1); /* NULL đọc ra số 0. */
    snprintf(out->name, sizeof(out->name), "%s", sqlite3_column_text(stmt, 2));

    const char *kind = (const char *)sqlite3_column_text(stmt, 3);
    out->kind = RESOURCE_FILE;
    if (strcmp(kind, "DIR") == 0) {
        out->kind = RESOURCE_DIR;
    }

    const char *visibility = (const char *)sqlite3_column_text(stmt, 4);
    out->visibility = PRIVATE;
    if (strcmp(visibility, "SHARED") == 0) {
        out->visibility = SHARED;
    } else if (strcmp(visibility, "PUBLIC") == 0) {
        out->visibility = PUBLIC;
    }

    out->size = (uint64_t)sqlite3_column_int64(stmt, 5);
    /* Thư mục không có hai cột này (NULL), khi đó để chuỗi rỗng. */
    if (sqlite3_column_type(stmt, 6) != SQLITE_NULL) {
        snprintf(out->storage_key, sizeof(out->storage_key), "%s", sqlite3_column_text(stmt, 6));
    }
    if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
        snprintf(out->sha256, sizeof(out->sha256), "%s", sqlite3_column_text(stmt, 7));
    }
    sqlite3_finalize(stmt);
    return RESULT_OK;
}

/**
 * @brief Kiểm tra `node_id` có nằm trong cây `root_id` không (tính cả chính nó).
 *
 * Đi ngược từ `node_id` lên các thư mục cha; gặp `root_id` thì có, hết cha thì không.
 *
 * @param[in]  node_id  Mục cần kiểm tra.
 * @param[in]  root_id  Gốc của cây.
 * @param[out] inside   Nhận 1 nếu nằm trong, 0 nếu không.
 * @return RESULT_OK nếu kiểm tra được; NOT_FOUND hoặc IO_ERROR nếu đọc DB lỗi.
 */
Result resource_is_descendant(int64_t node_id, int64_t root_id, int *inside) {
    *inside = 0;
    int64_t current = node_id;
    while (current > 0) {
        if (current == root_id) {
            *inside = 1;
            return RESULT_OK;
        }
        Resource item;
        Result r = resource_get(current, &item);
        if (r != RESULT_OK) {
            return r;
        }
        current = item.parent_id;
    }
    return RESULT_OK;
}

/* ==================== 2. Chụp cây thư mục ==================== */

/**
 * @brief Thêm một mục vào ảnh chụp rồi gọi đệ quy cho từng mục con (duyệt theo chiều sâu).
 *
 * @param[in]     id            Mục đang xét.
 * @param[in]     parent_index  Vị trí của cha trong `out->entries`; -1 ở gốc.
 * @param[in]     depth         Tầng hiện tại, gốc là 1.
 * @param[in,out] out           Ảnh chụp đang được điền.
 * @return RESULT_OK; TOO_LARGE nếu quá nhiều mục hoặc quá sâu; NOT_FOUND hoặc IO_ERROR.
 */
static Result visit_node(int64_t id, int parent_index, int depth, TreeSnapshot *out) {
    if (depth > TREE_DEPTH_MAX || out->count >= TREE_MAX) {
        return TOO_LARGE;
    }

    /* 1. Ghi mục này trước, nên cha luôn đứng trước con trong mảng. */
    int index = out->count;
    Result r = resource_get(id, &out->entries[index].resource);
    if (r != RESULT_OK) {
        return r;
    }
    out->entries[index].parent_index = parent_index;
    out->count++;
    if (out->entries[index].resource.kind != RESOURCE_DIR) {
        return RESULT_OK; /* File thì không có con. */
    }

    /* 2. Là thư mục: tìm các con và lặp lại việc trên với từng con. */
    sqlite3_stmt *stmt = db_prepare("SELECT id FROM resources WHERE parent_id = ? ORDER BY id");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);
    int step = sqlite3_step(stmt);
    while (r == RESULT_OK && step == SQLITE_ROW) {
        r = visit_node(sqlite3_column_int64(stmt, 0), index, depth + 1, out);
        if (r == RESULT_OK) {
            step = sqlite3_step(stmt);
        }
    }
    sqlite3_finalize(stmt);
    if (r == RESULT_OK && step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return r;
}

/**
 * @brief Chụp toàn bộ cây bắt đầu từ `root_id`.
 *
 * @param[in]  root_id  Gốc của cây.
 * @param[out] out      Vùng nhớ do người gọi malloc.
 * @return RESULT_OK, TOO_LARGE, NOT_FOUND hoặc IO_ERROR.
 */
Result tree_snapshot(int64_t root_id, TreeSnapshot *out) {
    out->count = 0;
    return visit_node(root_id, -1, 1, out);
}

/* ==================== 3. CWD và LIST ==================== */

/**
 * @brief CWD {id}: đổi thư mục đang đứng của kết nối này.
 *
 * @param[in,out] c     Kết nối gửi lệnh.
 * @param[in]     args  Tham số của lệnh.
 * @param[out]    data  Nhận `{cwd_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_cwd(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đích phải tồn tại và là thư mục. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) {
        return BAD_REQUEST;
    }
    Resource target;
    Result r = resource_get(id, &target);
    if (r != RESULT_OK) {
        return r;
    }
    if (target.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* 2. Cần quyền x (đi vào thư mục), giống lệnh cd của Linux. */
    r = acl_can(c->user_id, id, ACTION_TRAVERSE);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Ghi nhớ vào kết nối; các lệnh sau không gửi parent_id sẽ dùng thư mục này. */
    c->cwd_id = id;
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "cwd_id", (double)id);
    return RESULT_OK;
}

/**
 * @brief Tính quyền r/w/x mà người dùng thật sự có trên một mục, để giao diện hiện đúng nút.
 *
 * @param[in]  user_id      Người dùng.
 * @param[in]  item         Mục cần tính.
 * @param[out] permissions  Nhận tổng của r=4, w=2, x=1.
 * @return RESULT_OK; IO_ERROR hoặc NOT_FOUND nếu đọc DB lỗi.
 */
Result resource_permissions(int64_t user_id, const Resource *item, int *permissions) {
    const Action actions[] = {ACTION_READ, ACTION_WRITE, ACTION_TRAVERSE};
    const int bits[] = {PERM_R, PERM_W, PERM_X};

    /* Thử lần lượt từng quyền. File không có quyền x nên chỉ thử hai quyền đầu. */
    int count = 2;
    if (item->kind == RESOURCE_DIR) {
        count = 3;
    }
    *permissions = 0;
    for (int i = 0; i < count; ++i) {
        Result r = acl_can(user_id, item->id, actions[i]);
        if (r == RESULT_OK) {
            *permissions |= bits[i];
        } else if (r != FORBIDDEN) {
            return r; /* Lỗi DB thật, khác với "không có quyền". */
        }
    }
    return RESULT_OK;
}

/**
 * @brief Đổi chế độ chia sẻ sang chuỗi.
 *
 * @param[in] v  Chế độ chia sẻ.
 * @return "PRIVATE", "SHARED" hoặc "PUBLIC".
 */
const char *visibility_name(Visibility v) {
    if (v == PUBLIC) return "PUBLIC";
    if (v == SHARED) return "SHARED";
    return "PRIVATE";
}

/**
 * @brief Đổi một file hoặc thư mục sang JSON. Không đưa `storage_key` ra ngoài.
 *
 * @param[in] item         Mục cần đổi.
 * @param[in] permissions  Quyền r/w/x của người đang xem.
 * @return Object JSON mới, người gọi sở hữu.
 */
cJSON *resource_json(const Resource *item, int permissions) {
    const char *kind = "FILE";
    if (item->kind == RESOURCE_DIR) {
        kind = "DIR";
    }
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(obj, "id", (double)item->id);
    cJSON_AddNumberToObject(obj, "parent_id", (double)item->parent_id);
    cJSON_AddNumberToObject(obj, "owner_id", (double)item->owner_id);
    cJSON_AddStringToObject(obj, "name", item->name);
    cJSON_AddStringToObject(obj, "kind", kind);
    cJSON_AddStringToObject(obj, "visibility", visibility_name(item->visibility));
    cJSON_AddNumberToObject(obj, "size", (double)item->size);
    cJSON_AddNumberToObject(obj, "permissions", permissions);
    return obj;
}

/**
 * @brief Đưa một mục con vào kết quả LIST nếu người dùng được thấy nó.
 *
 * @param[in]     user_id  Người dùng.
 * @param[in]     id       ID mục con.
 * @param[in,out] items    Mảng JSON kết quả.
 * @return RESULT_OK (kể cả khi bỏ qua vì không có quyền) hoặc lỗi đọc DB.
 */
static Result add_list_item(int64_t user_id, int64_t id, cJSON *items) {
    Resource item;
    Result r = resource_get(id, &item);
    if (r != RESULT_OK) {
        return r;
    }

    /* Thấy file cần quyền r, thấy thư mục cần quyền x. Không có quyền thì bỏ qua, không báo lỗi. */
    Action action = ACTION_READ;
    if (item.kind == RESOURCE_DIR) {
        action = ACTION_TRAVERSE;
    }
    r = acl_can(user_id, id, action);
    if (r == FORBIDDEN) {
        return RESULT_OK;
    }
    if (r != RESULT_OK) {
        return r;
    }

    int permissions = 0;
    r = resource_permissions(user_id, &item, &permissions);
    if (r != RESULT_OK) {
        return r;
    }
    cJSON_AddItemToArray(items, resource_json(&item, permissions));
    return RESULT_OK;
}

/**
 * @brief LIST {parent_id?, limit?, after_id?}: liệt kê một trang các mục con.
 *
 * Phân trang bằng ID: trang sau bắt đầu từ mục có ID lớn hơn `after_id`.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{items, next_after_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_list(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số. Không gửi parent_id thì liệt kê thư mục đang đứng. */
    int64_t parent_id = 0;
    int limit = 0;
    int64_t after_id = 0;
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id) ||
        !page_args(args, 20, &limit, &after_id)) {
        return BAD_REQUEST;
    }

    /* 2. Phải là thư mục và có quyền r + x. */
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    r = acl_can(c->user_id, parent_id, ACTION_LIST);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Xin dư một dòng (limit + 1): nếu có dòng dư nghĩa là còn trang sau. */
    sqlite3_stmt *stmt =
        db_prepare("SELECT id FROM resources WHERE parent_id = ? AND id > ? ORDER BY id LIMIT ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_int64(stmt, 2, after_id);
    sqlite3_bind_int(stmt, 3, limit + 1);

    /* 4. Đưa từng mục vào mảng items. */
    *data = cJSON_CreateObject();
    cJSON *items = cJSON_AddArrayToObject(*data, "items");
    int64_t last_id = 0;
    int count = 0;
    int step = sqlite3_step(stmt);
    while (r == RESULT_OK && step == SQLITE_ROW && count < limit) {
        last_id = sqlite3_column_int64(stmt, 0);
        r = add_list_item(c->user_id, last_id, items);
        count++;
        step = sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
    if (r != RESULT_OK) {
        return r;
    }

    /* 5. DONE: đã hết, không còn trang sau. ROW: đang đứng ở dòng dư, còn trang sau. */
    if (step == SQLITE_DONE) {
        last_id = 0;
    } else if (step != SQLITE_ROW) {
        return IO_ERROR;
    }
    add_next_cursor(*data, last_id);
    return RESULT_OK;
}

/* ==================== 4. MKDIR ==================== */

/**
 * @brief Kiểm tra tên còn trống rồi giữ chỗ tên đó cho client.
 *
 * Upload và COPY kéo dài nhiều lượt select(), file chưa có trong DB. Giữ chỗ tên trong RAM để
 * trong lúc đó người khác không tạo trùng. Dùng xong phải gọi `reservation_release()`.
 *
 * @param[in] parent_id  Thư mục sẽ chứa mục mới.
 * @param[in] name       Tên muốn dùng.
 * @param[in] client_id  Vị trí của client trong mảng `clients`.
 * @return RESULT_OK; BAD_REQUEST nếu tên sai hoặc cha không phải thư mục; CONFLICT nếu trùng tên;
 *         BUSY nếu thư mục cha đang bị khóa; NOT_FOUND hoặc IO_ERROR.
 */
Result resource_reserve_name(int64_t parent_id, const char *name, int client_id) {
    /* 1. Tên đúng luật và cha là thư mục. */
    if (!resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    Resource parent;
    Result r = resource_get(parent_id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* 2. Tên chưa có trong DB. */
    sqlite3_stmt *stmt = db_prepare("SELECT 1 FROM resources WHERE parent_id = ? AND name = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) {
        return CONFLICT;
    }
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* 3. Tên chưa bị client khác giữ chỗ. */
    return reservation_acquire(parent_id, name, client_id);
}

/**
 * @brief Thêm một thư mục vào DB. Người gọi đã kiểm quyền và giữ chỗ tên.
 *
 * @param[in]  owner_id   Chủ của thư mục mới.
 * @param[in]  parent_id  Thư mục cha.
 * @param[in]  name       Tên đã kiểm tra.
 * @param[out] id         Nhận ID thư mục mới.
 * @return RESULT_OK, CONFLICT nếu trùng tên, hoặc IO_ERROR.
 */
Result resource_mkdir(int64_t owner_id, int64_t parent_id, const char *name, int64_t *id) {
    sqlite3_stmt *stmt = db_prepare("INSERT INTO resources(owner_id, parent_id, name, kind) "
                                    "VALUES(?, ?, ?, 'DIR')"); /* visibility mặc định PRIVATE. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, owner_id);
    sqlite3_bind_int64(stmt, 2, parent_id);
    sqlite3_bind_text(stmt, 3, name, -1, SQLITE_TRANSIENT);
    Result r = db_finish_write(stmt);
    if (r == RESULT_OK) {
        *id = sqlite3_last_insert_rowid(db_handle());
    }
    return r;
}

/**
 * @brief MKDIR {parent_id?, name}: tạo thư mục mới.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id}` của thư mục mới.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số. Không gửi parent_id thì tạo trong thư mục đang đứng. */
    int64_t parent_id = 0;
    const char *name = json_text(args, "name");
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id) || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }

    /* 2. Cần quyền w + x trên thư mục cha. */
    Result r = acl_can(c->user_id, parent_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Giữ tên, thêm vào DB, rồi nhả tên ngay vì thư mục đã có trong DB. */
    int slot = (int)(c - clients); /* Vị trí của client này trong mảng clients. */
    r = resource_reserve_name(parent_id, name, slot);
    if (r != RESULT_OK) {
        return r;
    }
    int64_t id = 0;
    r = resource_mkdir(c->user_id, parent_id, name, &id);
    reservation_release(parent_id, name, slot);
    if (r != RESULT_OK) {
        return r;
    }

    /* 4. Trả ID thư mục mới. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    return RESULT_OK;
}

/* ==================== 5. RENAME, MOVE, DELETE ==================== */

/**
 * @brief Các điều kiện chung trước khi đổi tên, di chuyển hoặc xóa một mục.
 *
 * @param[in]  c       Kết nối đã đăng nhập.
 * @param[in]  id      Mục cần sửa.
 * @param[in]  action  ACTION_RENAME, ACTION_MOVE hoặc ACTION_DELETE.
 * @param[out] out     Nhận metadata của mục.
 * @return RESULT_OK nếu được phép; NOT_FOUND, FORBIDDEN, BUSY hoặc IO_ERROR.
 */
static Result check_can_modify(Client *c, int64_t id, Action action, Resource *out) {
    /* 1. Phải tồn tại và không phải thư mục root. */
    Result r = resource_get(id, out);
    if (r != RESULT_OK) {
        return r;
    }
    if (out->parent_id == 0) {
        return FORBIDDEN;
    }

    /* 2. Phải là chủ của mục đó, và được ghi vào thư mục cha. */
    r = acl_can(c->user_id, id, action);
    if (r != RESULT_OK) {
        return r;
    }
    r = acl_can(c->user_id, out->parent_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Bên trong không có ai đang tải xuống, sao chép (khóa) hay tải lên (giữ chỗ tên). */
    int locked = 0;
    int reserved = 0;
    r = lock_busy_tree(id, &locked);
    if (r != RESULT_OK) {
        return r;
    }
    r = reservation_busy_tree(id, &reserved);
    if (r != RESULT_OK) {
        return r;
    }
    if (locked || reserved) {
        return BUSY;
    }
    return RESULT_OK;
}

/**
 * @brief RENAME {id, name}: đổi tên file hoặc thư mục.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id, name}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT hoặc IO_ERROR.
 */
Result handle_rename(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số và kiểm tra điều kiện. */
    int64_t id = 0;
    const char *name = json_text(args, "name");
    if (!json_id(args, "id", &id) || !resource_valid_name(name)) {
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_RENAME, &item);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Đổi tên trong DB. Tên mới giống tên cũ thì không cần làm gì. */
    if (strcmp(item.name, name) != 0) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(item.parent_id, name, slot);
        if (r != RESULT_OK) {
            return r;
        }
        r = IO_ERROR;
        sqlite3_stmt *stmt = db_prepare("UPDATE resources SET name = ? WHERE id = ?");
        if (stmt != NULL) {
            sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, id);
            r = db_finish_write(stmt);
        }
        reservation_release(item.parent_id, name, slot);
        if (r != RESULT_OK) {
            return r;
        }
    }

    /* 3. Trả tên mới. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    cJSON_AddStringToObject(*data, "name", name);
    return RESULT_OK;
}

/**
 * @brief Đổi thư mục cha của một mục trong DB.
 *
 * @param[in] id              Mục cần chuyển.
 * @param[in] destination_id  Thư mục cha mới.
 * @return RESULT_OK; BAD_REQUEST nếu chuyển vào trong chính nó; CONFLICT nếu trùng tên;
 *         NOT_FOUND hoặc IO_ERROR.
 */
Result resource_move(int64_t id, int64_t destination_id) {
    /* Chuyển a vào a/b sẽ tạo vòng lặp cha-con, cả nhánh bị tách khỏi cây. Phải chặn. */
    int inside = 0;
    Result r = resource_is_descendant(destination_id, id, &inside);
    if (r != RESULT_OK) {
        return r;
    }
    if (inside) {
        return BAD_REQUEST;
    }

    /* Chỉ cần đổi parent_id của mục này; mọi thứ bên trong tự đi theo. */
    sqlite3_stmt *stmt = db_prepare("UPDATE resources SET parent_id = ? WHERE id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, destination_id);
    sqlite3_bind_int64(stmt, 2, id);
    return db_finish_write(stmt);
}

/**
 * @brief MOVE {id, dest_parent_id}: chuyển file hoặc thư mục sang thư mục khác.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id, parent_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT hoặc IO_ERROR.
 */
Result handle_move(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số; được sửa mục nguồn và được ghi vào thư mục đích. */
    int64_t id = 0;
    int64_t dest_id = 0;
    if (!json_id(args, "id", &id) || !json_id(args, "dest_parent_id", &dest_id)) {
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_MOVE, &item);
    if (r != RESULT_OK) {
        return r;
    }
    r = acl_can(c->user_id, dest_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Giữ tên ở thư mục đích rồi đổi cha. Đích chính là cha cũ thì không cần làm gì. */
    if (dest_id != item.parent_id) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(dest_id, item.name, slot);
        if (r != RESULT_OK) {
            return r;
        }
        r = resource_move(id, dest_id);
        reservation_release(dest_id, item.name, slot);
        if (r != RESULT_OK) {
            return r;
        }
    }

    /* 3. Trả thư mục cha mới. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    cJSON_AddNumberToObject(*data, "parent_id", (double)dest_id);
    return RESULT_OK;
}

/**
 * @brief Xóa cả cây: xóa trong DB trước, sau đó xóa nội dung file trên đĩa.
 *
 * Người gọi đã kiểm quyền và trạng thái bận. Xóa file trên đĩa lỗi thì chỉ in cảnh báo, vì với
 * người dùng mục đó đã biến mất rồi.
 *
 * @param[in] tree  Ảnh chụp của cây cần xóa.
 * @return RESULT_OK nếu DB đã xóa xong; FORBIDDEN nếu là thư mục root; IO_ERROR nếu SQLite lỗi
 *         (khi đó không xóa gì).
 */
Result resource_delete_tree(const TreeSnapshot *tree) {
    if (tree->entries[0].resource.parent_id == 0) {
        return FORBIDDEN;
    }

    /* 1. Xóa các dòng trong một transaction. Đi từ cuối mảng về đầu để con bị xóa trước cha,
     *    vì khóa ngoại không cho xóa thư mục còn con. */
    Result r = db_begin();
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = tree->count - 1; i >= 0; --i) {
        sqlite3_stmt *stmt = db_prepare("DELETE FROM resources WHERE id = ?");
        if (stmt == NULL) {
            return db_end(IO_ERROR);
        }
        sqlite3_bind_int64(stmt, 1, tree->entries[i].resource.id);
        r = db_finish_write(stmt);
        if (r != RESULT_OK) {
            return db_end(IO_ERROR); /* Bỏ hết, không để cây bị xóa một nửa. */
        }
    }
    r = db_end(RESULT_OK);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. DB đã lưu xong mới xóa file trên đĩa; làm ngược lại mà DB lỗi thì mất dữ liệu. */
    for (int i = 0; i < tree->count; ++i) {
        const Resource *item = &tree->entries[i].resource;
        if (item->kind != RESOURCE_FILE) {
            continue;
        }
        r = storage_remove_blob(item->storage_key);
        if (r != RESULT_OK && r != NOT_FOUND) {
            fprintf(stderr, "[storage] khong xoa duoc blob cua resource %lld\n",
                    (long long)item->id);
        }
    }
    return RESULT_OK;
}

/**
 * @brief Đưa các client đang đứng trong cây vừa bị xóa về thư mục root của họ.
 *
 * @param[in] tree  Ảnh chụp của cây đã xóa.
 */
static void reset_clients_cwd(const TreeSnapshot *tree) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        for (int j = 0; j < tree->count; ++j) {
            if (clients[i].fd >= 0 && clients[i].cwd_id == tree->entries[j].resource.id) {
                clients[i].cwd_id = clients[i].root_id;
            }
        }
    }
}

/**
 * @brief DELETE {id}: xóa file, hoặc xóa thư mục cùng mọi thứ bên trong.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_delete(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số và kiểm tra mục gốc. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) {
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_DELETE, &item);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Chụp cả cây và kiểm quyền từng mục: có đồ của người khác bên trong thì không xóa gì. */
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }
    r = tree_snapshot(id, tree);
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        const Resource *node = &tree->entries[i].resource;
        r = acl_can(c->user_id, node->id, ACTION_DELETE);
        if (r == RESULT_OK) {
            r = acl_can(c->user_id, node->parent_id, ACTION_CREATE);
        }
    }

    /* 3. Đủ quyền hết thì xóa. */
    if (r == RESULT_OK) {
        r = resource_delete_tree(tree);
    }
    if (r == RESULT_OK) {
        reset_clients_cwd(tree);
        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)id);
    }
    free(tree);
    return r;
}
