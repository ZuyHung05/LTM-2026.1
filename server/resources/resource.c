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
 * @return 1 nếu dài 1..255 byte, khác "." và "..", không có `/`, `\` hay ký tự điều khiển; 0 nếu
 * không.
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
    sqlite3_stmt *stmt = db_prepare("SELECT owner_id, parent_id, name, kind, visibility, "
                                    "public_permissions, size, storage_key, sha256 "
                                    "FROM resources WHERE id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id); /* Gán ID tài nguyên cần đọc vào `?` thứ 1. */
    int step = sqlite3_step(stmt);   /* Chạy SELECT lấy 1 dòng metadata. */
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt); /* Hủy statement trước khi trả lỗi. */
        if (step == SQLITE_DONE) {
            return NOT_FOUND;
        }
        return IO_ERROR;
    }

    /* Chép từng cột ra struct. Phải chép trước finalize vì con trỏ column_text chỉ sống tới lúc đó.
     */
    memset(out, 0, sizeof(*out));
    out->id = id;
    out->owner_id = sqlite3_column_int64(stmt, 0);  /* Đọc cột 0 (owner_id). */
    out->parent_id = sqlite3_column_int64(stmt, 1); /* Đọc cột 1 (parent_id; NULL đọc ra 0). */
    snprintf(out->name, sizeof(out->name), "%s",
             sqlite3_column_text(stmt, 2)); /* Đọc cột 2 (name). */

    const char *kind =
        (const char *)sqlite3_column_text(stmt, 3); /* Đọc cột 3 (kind: "FILE"/"DIR"). */
    out->kind = RESOURCE_FILE;
    if (strcmp(kind, "DIR") == 0) {
        out->kind = RESOURCE_DIR;
    }

    const char *visibility =
        (const char *)sqlite3_column_text(stmt, 4); /* Đọc cột 4 (visibility). */
    out->visibility = PRIVATE;
    if (strcmp(visibility, "SHARED") == 0) {
        out->visibility = SHARED;
    } else if (strcmp(visibility, "PUBLIC") == 0) {
        out->visibility = PUBLIC;
    }

    out->public_permissions = sqlite3_column_int(stmt, 5); /* Đọc cột 5 (public_permissions). */
    out->size = (uint64_t)sqlite3_column_int64(stmt, 6);   /* Đọc cột 6 (size byte). */
    /* Thư mục không có hai cột này (NULL), khi đó để chuỗi rỗng. */
    if (sqlite3_column_type(stmt, 7) !=
        SQLITE_NULL) { /* Kiểm cột 7 (storage_key) khác NULL rồi mới đọc. */
        snprintf(out->storage_key, sizeof(out->storage_key), "%s", sqlite3_column_text(stmt, 7));
    }
    if (sqlite3_column_type(stmt, 8) !=
        SQLITE_NULL) { /* Kiểm cột 8 (sha256) khác NULL rồi mới đọc. */
        snprintf(out->sha256, sizeof(out->sha256), "%s", sqlite3_column_text(stmt, 8));
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi đã chép xong mọi cột. */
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
        Result r =
            resource_get(current, &item); /* Đọc nút hiện tại để lấy parent_id leo lên tiếp. */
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
    Result r = resource_get(
        id, &out->entries[index].resource); /* Nạp metadata nút hiện tại vào mảng snapshot. */
    if (r != RESULT_OK) {
        return r;
    }
    out->entries[index].parent_index = parent_index;
    out->count++;
    if (out->entries[index].resource.kind != RESOURCE_DIR) {
        return RESULT_OK; /* File thì không có con. */
    }

    /* 2. Là thư mục: tìm các con và lặp lại việc trên với từng con. */
    sqlite3_stmt *stmt =
        db_prepare("SELECT id FROM resources WHERE parent_id = ? ORDER BY id"); /* Lấy danh sách ID
                                                                                   con trực tiếp. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id); /* Gán ID thư mục cha vào `?` thứ 1. */
    int step = sqlite3_step(stmt);   /* Lấy ID mục con đầu tiên. */
    while (r == RESULT_OK && step == SQLITE_ROW) {
        r = visit_node(sqlite3_column_int64(stmt, 0), index, depth + 1,
                       out); /* Đọc cột 0 (ID con) rồi đệ quy DFS xuống con đó. */
        if (r == RESULT_OK) {
            step = sqlite3_step(stmt); /* Lấy ID mục con tiếp theo. */
        }
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi duyệt xong các con. */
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
    return visit_node(root_id, -1, 1,
                      out); /* Bắt đầu duyệt DFS từ gốc (depth = 1, không có cha). */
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
    if (!json_id(args, "id", &id)) { /* Đọc args.id thư mục muốn chuyển tới. */
        return BAD_REQUEST;
    }
    Resource target;
    Result r = resource_get(id, &target); /* Đọc metadata thư mục đích từ DB. */
    if (r != RESULT_OK) {
        return r;
    }
    if (target.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* 2. Cần quyền x (đi vào thư mục), giống lệnh cd của Linux. */
    r = acl_can(c->user_id, id,
                ACTION_TRAVERSE); /* Kiểm quyền x trên thư mục đích và các thư mục cha. */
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
        Result r = acl_can(user_id, item->id,
                           actions[i]); /* Thử từng quyền READ/WRITE/TRAVERSE để ghép bitmask. */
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
    if (v == PUBLIC) {
        return "PUBLIC";
    }
    if (v == SHARED) {
        return "SHARED";
    }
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
    Result r = resource_get(id, &item); /* Đọc metadata mục con từ SQLite. */
    if (r != RESULT_OK) {
        return r;
    }

    /* Thấy file cần quyền r, thấy thư mục cần quyền x. Không có quyền thì bỏ qua, không báo lỗi. */
    Action action = ACTION_READ;
    if (item.kind == RESOURCE_DIR) {
        action = ACTION_TRAVERSE;
    }
    r = acl_can(user_id, id, action); /* Lọc mục theo quyền thấy của user. */
    if (r == FORBIDDEN) {
        return RESULT_OK;
    }
    if (r != RESULT_OK) {
        return r;
    }

    int permissions = 0;
    r = resource_permissions(user_id, &item, &permissions); /* Tính bitmask r/w/x cho mục này. */
    if (r != RESULT_OK) {
        return r;
    }
    cJSON_AddItemToArray(
        items,
        resource_json(&item, permissions)); /* Đổi sang JSON (ẩn storage_key) và thêm vào mảng. */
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
    if (!optional_id(args, "parent_id", c->cwd_id,
                     &parent_id) ||                /* Đọc parent_id (mặc định c->cwd_id). */
        !page_args(args, 20, &limit, &after_id)) { /* Đọc limit (<=20) và after_id phân trang. */
        return BAD_REQUEST;
    }

    /* 2. Phải là thư mục và có quyền r + x. */
    Resource parent;
    Result r = resource_get(parent_id, &parent); /* Đọc metadata thư mục cha. */
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    r = acl_can(c->user_id, parent_id, ACTION_LIST); /* Kiểm quyền r + x trên thư mục cha. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Xin dư một dòng (limit + 1): nếu có dòng dư nghĩa là còn trang sau. */
    sqlite3_stmt *stmt = db_prepare(
        "SELECT id FROM resources WHERE parent_id = ? AND id > ? ORDER BY id LIMIT ?"); /* Lấy 1
                                                                                           trang
                                                                                           con. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id); /* Gán ID thư mục cha vào `?` thứ 1. */
    sqlite3_bind_int64(stmt, 2, after_id);  /* Gán con trỏ trang trước vào `?` thứ 2 (id > ?). */
    sqlite3_bind_int(stmt, 3,
                     limit + 1); /* Gán limit + 1 vào `?` thứ 3 để kiểm còn trang sau không. */

    /* 4. Đưa từng mục vào mảng items. */
    *data = cJSON_CreateObject();
    cJSON *items = cJSON_AddArrayToObject(*data, "items");
    int64_t last_id = 0;
    int count = 0;
    int step = sqlite3_step(stmt); /* Lấy ID mục con đầu tiên. */
    while (r == RESULT_OK && step == SQLITE_ROW && count < limit) {
        last_id = sqlite3_column_int64(stmt, 0); /* Đọc cột 0 (ID mục con). */
        r = add_list_item(c->user_id, last_id,
                          items); /* Kiểm quyền thấy và thêm mục con vào mảng items. */
        count++;
        step = sqlite3_step(stmt); /* Đọc mục con tiếp theo. */
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi đọc xong trang. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 5. DONE: đã hết, không còn trang sau. ROW: đang đứng ở dòng dư, còn trang sau. */
    if (step == SQLITE_DONE) {
        last_id = 0;
    } else if (step != SQLITE_ROW) {
        return IO_ERROR;
    }
    add_next_cursor(*data, last_id); /* Ghi trường next_after_id cho trang kế tiếp. */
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
    /* 1. Kiểm thư mục cha có tồn tại và đúng là thư mục (DIR) không. */
    Resource parent;
    Result r = resource_get(parent_id, &parent); /* Truy vấn SQLite lấy metadata của parent_id (trả NOT_FOUND nếu không có). */
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm tên này chưa tồn tại trong thư mục cha trên SQLite. */
    sqlite3_stmt *stmt = db_prepare( /* Biên dịch câu SELECT kiểm xem đã có mục trùng (parent_id, name) chưa. */
        "SELECT 1 FROM resources WHERE parent_id = ? AND name = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id); /* Gán ID thư mục cha vào `?` thứ 1. */
    sqlite3_bind_text(stmt, 2, name, -1,
                      SQLITE_TRANSIENT); /* Gán tên cần kiểm trùng vào `?` thứ 2. */
    int step = sqlite3_step(stmt);       /* Chạy SELECT: SQLITE_ROW = đã trùng tên, SQLITE_DONE = chưa có. */
    sqlite3_finalize(stmt);              /* Giải phóng statement ngay sau khi kiểm tra. */
    if (step == SQLITE_ROW) {
        return CONFLICT;
    }
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* 3. Ghi phiếu giữ chỗ trong RAM (bảng reserves[64]) để tránh 2 client cùng tạo trùng tên. */
    return reservation_acquire(
        parent_id, name,
        client_id); /* Kiểm cha không nằm trong locks[] (BUSY), tên chưa ai đặt trong reserves[] (CONFLICT), rồi ghi vào 1 ô trống. */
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
    sqlite3_stmt *stmt = db_prepare(
        "INSERT INTO resources(owner_id, parent_id, name, kind) " /* Chuẩn bị INSERT thư mục mới. */
        "VALUES(?, ?, ?, 'DIR')");                                /* visibility mặc định PRIVATE. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, owner_id);                  /* Gán chủ thư mục vào `?` thứ 1. */
    sqlite3_bind_int64(stmt, 2, parent_id);                 /* Gán thư mục cha vào `?` thứ 2. */
    sqlite3_bind_text(stmt, 3, name, -1, SQLITE_TRANSIENT); /* Gán tên thư mục mới vào `?` thứ 3. */
    Result r = db_finish_write(stmt); /* Thực thi INSERT và tự finalize statement. */
    if (r == RESULT_OK) {
        *id = sqlite3_last_insert_rowid(db_handle()); /* Lấy ID tự tăng vừa sinh cho thư mục mới. */
    }
    return r;
}

/**
 * @brief MKDIR {parent_id?, name}: tạo thư mục mới.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id}` của thư mục mới.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc
 * IO_ERROR.
 */
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số. Không gửi parent_id thì tạo trong thư mục đang đứng. */
    int64_t parent_id = 0;
    const char *name = json_text(args, "name"); /* Lấy tên thư mục mới từ JSON args. */
    if (!optional_id(args, "parent_id", c->cwd_id,
                     &parent_id) ||   /* Đọc parent_id (mặc định c->cwd_id). */
        !resource_valid_name(name)) { /* Kiểm tính hợp lệ tên thư mục. */
        return BAD_REQUEST;
    }

    /* 2. Cần quyền w + x trên thư mục cha. */
    Result r =
        acl_can(c->user_id, parent_id, ACTION_CREATE); /* Kiểm quyền tạo mới trên thư mục cha. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Giữ tên, thêm vào DB, rồi nhả tên ngay vì thư mục đã có trong DB. */
    int slot = (int)(c - clients); /* Vị trí của client này trong mảng clients. */
    r = resource_reserve_name(parent_id, name, slot); /* Kiểm trùng DB + đặt chỗ tên trong RAM. */
    if (r != RESULT_OK) {
        return r;
    }
    int64_t id = 0;
    r = resource_mkdir(c->user_id, parent_id, name,
                       &id);                    /* Ghi dòng thư mục mới vào bảng resources. */
    reservation_release(parent_id, name, slot); /* Nhả đặt chỗ RAM vì tên đã nằm trong DB. */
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
    Result r = resource_get(id, out); /* Đọc metadata mục cần sửa. */
    if (r != RESULT_OK) {
        return r;
    }
    // Không được modify thư mục gốc
    if (out->parent_id == 0) {
        return FORBIDDEN; // trả về 403 không có quyền
    }

    /* 2. Phải là chủ của mục đó, và được ghi vào thư mục cha. */
    r = acl_can(c->user_id, id, action); /* Kiểm chủ sở hữu được RENAME/MOVE/DELETE mục này. */
    if (r != RESULT_OK) {
        return r;
    }
    r = acl_can(c->user_id, out->parent_id,
                ACTION_CREATE); /* Kiểm quyền ghi (w+x) trên thư mục cha. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Bên trong không có ai đang tải xuống, sao chép (khóa) hay tải lên (giữ chỗ tên). */
    int locked = 0;
    int reserved = 0;
    r = lock_busy_tree(id,
                       &locked); /* Kiểm cây `id` hoặc cha của nó có đang bị khóa đọc/ghi không. */
    if (r != RESULT_OK) {
        return r;
    }
    r = reservation_busy_tree(id,
                              &reserved); /* Kiểm bên trong cây `id` có ai đang upload dở không. */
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
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT hoặc
 * IO_ERROR.
 */
Result handle_rename(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số và kiểm tra điều kiện. */
    int64_t id = 0;
    const char *name = json_text(args, "name"); /* Đọc tên mới từ JSON args. */
    if (!json_id(args, "id", &id) ||
        !resource_valid_name(name)) { /* Kiểm id hợp lệ và tên đúng luật. */
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_RENAME,
                                &item); /* Kiểm tồn tại, quyền chủ và không đang bận. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Đổi tên trong DB. Tên mới giống tên cũ thì không cần làm gì. */
    if (strcmp(item.name, name) != 0) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(item.parent_id, name,
                                  slot); /* Kiểm trùng tên mới và đặt chỗ trong RAM. */
        if (r != RESULT_OK) {
            return r;
        }
        r = IO_ERROR;
        sqlite3_stmt *stmt = db_prepare(
            "UPDATE resources SET name = ? WHERE id = ?"); /* Cập nhật cột name trong DB. */
        if (stmt != NULL) {
            sqlite3_bind_text(stmt, 1, name, -1,
                              SQLITE_TRANSIENT); /* Gán tên mới vào `?` thứ 1 (SET name = ?). */
            sqlite3_bind_int64(stmt, 2, id);     /* Gán ID mục cần đổi tên vào `?` thứ 2. */
            r = db_finish_write(stmt);           /* Thực thi UPDATE và finalize statement. */
        }
        reservation_release(item.parent_id, name, slot); /* Nhả đặt chỗ tên mới trong RAM. */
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
    Result r = resource_is_descendant(
        destination_id, id, &inside); /* Kiểm thư mục đích có nằm trong chính `id` không. */
    if (r != RESULT_OK) {
        return r;
    }
    if (inside) {
        return BAD_REQUEST;
    }

    /* Chỉ cần đổi parent_id của mục này; mọi thứ bên trong tự đi theo. */
    sqlite3_stmt *stmt = db_prepare(
        "UPDATE resources SET parent_id = ? WHERE id = ?"); /* Đổi thư mục cha trong DB. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(
        stmt, 1, destination_id);    /* Gán ID thư mục cha mới vào `?` thứ 1 (SET parent_id = ?). */
    sqlite3_bind_int64(stmt, 2, id); /* Gán ID mục cần chuyển vào `?` thứ 2 (WHERE id = ?). */
    return db_finish_write(stmt);    /* Thực thi UPDATE và finalize statement. */
}

/**
 * @brief MOVE {id, dest_parent_id}: chuyển file hoặc thư mục sang thư mục khác.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id, parent_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT hoặc
 * IO_ERROR.
 */
Result handle_move(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số; được sửa mục nguồn và được ghi vào thư mục đích. */
    int64_t id = 0;
    int64_t dest_id = 0;
    if (!json_id(args, "id", &id) ||
        !json_id(args, "dest_parent_id", &dest_id)) { /* Đọc id nguồn và id cha đích. */
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_MOVE,
                                &item); /* Kiểm quyền sửa mục nguồn và không bị khóa/bận. */
    if (r != RESULT_OK) {
        return r;
    }
    r = acl_can(c->user_id, dest_id, ACTION_CREATE); /* Kiểm quyền ghi (w+x) vào thư mục đích. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Giữ tên ở thư mục đích rồi đổi cha. Đích chính là cha cũ thì không cần làm gì. */
    if (dest_id != item.parent_id) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(dest_id, item.name,
                                  slot); /* Kiểm trùng tên ở đích và đặt chỗ RAM. */
        if (r != RESULT_OK) {
            return r;
        }
        r = resource_move(id, dest_id); /* Chặn vòng lặp cha-con rồi UPDATE parent_id. */
        reservation_release(dest_id, item.name, slot); /* Nhả đặt chỗ RAM sau khi move xong. */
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
    Result r = db_begin(); /* Mở transaction xóa nguyên tử cả cây. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = tree->count - 1; i >= 0; --i) {
        sqlite3_stmt *stmt =
            db_prepare("DELETE FROM resources WHERE id = ?"); /* Xóa từng nút từ lá lên gốc. */
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* ROLLBACK toàn bộ transaction. */
        }
        sqlite3_bind_int64(stmt, 1,
                           tree->entries[i].resource.id); /* Gán ID nút cần xóa vào `?` thứ 1. */
        r = db_finish_write(stmt); /* Thực thi DELETE và finalize statement. */
        if (r != RESULT_OK) {
            return db_end(IO_ERROR); /* Bỏ hết, không để cây bị xóa một nửa. */
        }
    }
    r = db_end(RESULT_OK); /* COMMIT xóa cả cây trong SQLite. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. DB đã lưu xong mới xóa file trên đĩa; làm ngược lại mà DB lỗi thì mất dữ liệu. */
    for (int i = 0; i < tree->count; ++i) {
        const Resource *item = &tree->entries[i].resource;
        if (item->kind != RESOURCE_FILE) {
            continue;
        }
        r = storage_remove_blob(item->storage_key); /* Xóa file blob vật lý khỏi storage/blobs/. */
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
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, TOO_LARGE hoặc
 * IO_ERROR.
 */
Result handle_delete(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số và kiểm tra mục gốc. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) { /* Đọc ID mục cần xóa. */
        return BAD_REQUEST;
    }
    Resource item;
    Result r = check_can_modify(c, id, ACTION_DELETE,
                                &item); /* Kiểm quyền xóa gốc và không có ai đang khóa/upload. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Chụp cả cây và kiểm quyền từng mục: có đồ của người khác bên trong thì không xóa gì. */
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }
    r = tree_snapshot(id, tree); /* Duyệt DFS chụp toàn bộ cây con cần xóa. */
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        const Resource *node = &tree->entries[i].resource;
        r = acl_can(c->user_id, node->id,
                    ACTION_DELETE); /* Kiểm quyền xóa từng nút con (phải là chủ). */
        if (r == RESULT_OK) {
            r = acl_can(c->user_id, node->parent_id,
                        ACTION_CREATE); /* Kiểm quyền ghi trên cha của nút con. */
        }
    }

    /* 3. Đủ quyền hết thì xóa. */
    if (r == RESULT_OK) {
        r = resource_delete_tree(
            tree); /* Xóa metadata trong 1 transaction DB rồi mới xóa blob trên đĩa. */
    }
    if (r == RESULT_OK) {
        reset_clients_cwd(tree); /* Đưa các phiên client đang đứng trong cây vừa xóa về root_id. */
        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)id);
    }
    free(tree);
    return r;
}
