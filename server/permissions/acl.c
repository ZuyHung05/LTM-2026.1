/*
 * Phân quyền. Phần 1 trả lời câu hỏi "có được phép không" (acl_can), mọi lệnh khác đều gọi vào đây.
 * Phần 2 là các lệnh thay đổi quyền: GET_ACL, SET_VISIBILITY, GRANT, REVOKE.
 *
 * Luật: chủ có mọi quyền. PRIVATE: chỉ chủ. PUBLIC: ai cũng đọc được. SHARED: xem bảng acl.
 * Quyền giống Linux: r=4 đọc, w=2 ghi, x=1 đi vào thư mục.
 */
#include "acl.h"
#include "../database/db.h"
#include "../protocol/command.h"
#include "../resources/resource.h"
#include <stdlib.h>
#include <string.h>

/* ==================== 1. Kiểm tra quyền ==================== */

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
 * @brief Kiểm quyền tại đúng một mục, chưa xét các thư mục cha.
 *
 * @param[in] user_id  Người dùng.
 * @param[in] item     Mục cần kiểm.
 * @param[in] need     Các quyền cần có, ví dụ `PERM_R | PERM_X`.
 * @return RESULT_OK nếu đủ quyền; FORBIDDEN nếu thiếu; IO_ERROR nếu SQLite lỗi.
 */
static Result check_one(int64_t user_id, const Resource *item, int need) {
    if (item->owner_id == user_id) {
        return RESULT_OK;
    }

    /* 1. Tính quyền đang có theo chế độ chia sẻ. PRIVATE thì giữ nguyên 0. */
    int have = 0;
    if (item->visibility == PUBLIC) {
        have = PERM_R;
        if (item->kind == RESOURCE_DIR) {
            have = PERM_R | PERM_X;
        }
    } else if (item->visibility == SHARED) {
        sqlite3_stmt *stmt =
            db_prepare("SELECT permissions FROM acl WHERE resource_id = ? AND user_id = ?");
        if (stmt == NULL) {
            return IO_ERROR;
        }
        sqlite3_bind_int64(stmt, 1, item->id); /* Gán ID tài nguyên vào `?` thứ 1. */
        sqlite3_bind_int64(stmt, 2, user_id);  /* Gán ID người dùng vào `?` thứ 2. */
        int step = sqlite3_step(stmt); /* Chạy SELECT lấy dòng quyền ACL (nếu có). */
        if (step == SQLITE_ROW) {
            have = sqlite3_column_int(stmt, 0); /* Đọc cột 0 (bitmask permissions 1..7). */
        }
        sqlite3_finalize(stmt); /* Hủy statement sau khi đọc xong. */
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            return IO_ERROR;
        }
    }

    /* 2. Phép & giữ lại các bit có ở cả hai; còn đủ need nghĩa là không thiếu quyền nào. */
    if ((have & need) == need) {
        return RESULT_OK;
    }
    return FORBIDDEN;
}

/**
 * @brief Kiểm tra người dùng có được làm một việc trên một tài nguyên không.
 *
 * Giống Linux: ngoài quyền tại chính mục đó, còn phải có quyền x trên các thư mục cha để "đi tới"
 * được nó. Điểm khác: mục người khác chia sẻ trực tiếp cho mình thì vào thẳng, không cần xét cha.
 *
 * @param[in] user_id      Người dùng.
 * @param[in] resource_id  Tài nguyên cần kiểm.
 * @param[in] action       Việc muốn làm.
 * @return RESULT_OK nếu được phép; FORBIDDEN nếu không; NOT_FOUND hoặc IO_ERROR.
 */
Result acl_can(int64_t user_id, int64_t resource_id, Action action) {
    Resource item;
    Result r = resource_get(resource_id, &item); /* Đọc metadata của mục cần kiểm tra quyền. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 1. Bốn việc này chỉ chủ được làm, dù người khác có quyền w. */
    int owner_only = (action == ACTION_RENAME || action == ACTION_DELETE ||
                      action == ACTION_MOVE || action == ACTION_SHARE);
    if (owner_only && item.owner_id != user_id) {
        return FORBIDDEN;
    }

    /* 2. Vòng đầu xét chính mục đó với quyền cần có, các vòng sau xét thư mục cha với quyền x. */
    int need = action_perm(action); /* Đổi hành động nghiệp vụ sang bitmask quyền r/w/x cần có. */
    if (need == 0) {
        return FORBIDDEN; /* Hành động lạ thì từ chối. */
    }
    while (1) {
        r = check_one(user_id, &item, need); /* Kiểm quyền của user tại riêng nút `item` hiện tại. */
        if (r != RESULT_OK) {
            return r;
        }

        /* Mục người khác chia sẻ trực tiếp, hoặc đã lên tới root của mình: đủ điều kiện. */
        if (item.owner_id != user_id || item.parent_id == 0) {
            return RESULT_OK;
        }
        r = resource_get(item.parent_id, &item); /* Leo lên thư mục cha để kiểm tiếp quyền x (TRAVERSE). */
        if (r != RESULT_OK) {
            return r;
        }
        need = PERM_X;
    }
}

/* ==================== 2. Các lệnh thay đổi quyền ==================== */

/**
 * @brief Đọc `id` trong tham số và kiểm tra người gọi là chủ của mục đó.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số có trường `id`.
 * @param[out] out   Nhận metadata.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
static Result read_owned_resource(Client *c, const cJSON *args, Resource *out) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t id = 0;
    if (!json_id(args, "id", &id)) { /* Đọc args.id (số nguyên dương >= 1). */
        return BAD_REQUEST;
    }
    Result r = resource_get(id, out); /* Nạp metadata mục từ SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    if (out->parent_id == 0) {
        return FORBIDDEN; /* Không cho chia sẻ thư mục root. */
    }
    return acl_can(c->user_id, id, ACTION_SHARE); /* Xác nhận người gọi là chủ sở hữu và có quyền chia sẻ. */
}

/**
 * @brief Đổi `username` trong tham số thành ID người dùng.
 *
 * @param[in]  args     Tham số có trường `username`.
 * @param[out] user_id  Nhận ID.
 * @return RESULT_OK, BAD_REQUEST nếu thiếu, NOT_FOUND nếu không có người này, hoặc IO_ERROR.
 */
static Result read_target_user(const cJSON *args, int64_t *user_id) {
    const char *username = json_text(args, "username"); /* Lấy tên người được cấp/thu hồi quyền. */
    if (username == NULL) {
        return BAD_REQUEST;
    }
    sqlite3_stmt *stmt = db_prepare("SELECT id FROM users WHERE username = ?"); /* Tìm user_id theo username. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT); /* Gán username vào `?` thứ 1. */
    int step = sqlite3_step(stmt); /* Chạy SELECT tìm user_id theo username. */
    Result r = IO_ERROR;
    if (step == SQLITE_ROW) {
        *user_id = sqlite3_column_int64(stmt, 0); /* Đọc cột 0 (id của user tìm thấy). */
        r = RESULT_OK;
    } else if (step == SQLITE_DONE) {
        r = NOT_FOUND;
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi đọc xong. */
    return r;
}

/**
 * @brief Lập danh sách các mục cần đổi quyền.
 *
 * Bình thường chỉ có một mục. Nếu client gửi `recursive: true` thì gồm mọi mục trong cây mà người
 * gọi là chủ; đồ của người khác nằm lẫn bên trong được giữ nguyên.
 *
 * @param[in]  c      Kết nối gửi lệnh.
 * @param[in]  args   Tham số có thể chứa `recursive`.
 * @param[in]  id     Mục gốc.
 * @param[out] ids    Mảng TREE_MAX phần tử nhận danh sách ID.
 * @param[out] count  Nhận số phần tử.
 * @return RESULT_OK, TOO_LARGE nếu cây quá lớn, hoặc IO_ERROR.
 */
static Result list_targets(Client *c, const cJSON *args, int64_t id, int64_t ids[TREE_MAX],
                           int *count) {
    *count = 0;
    if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "recursive"))) {
        ids[0] = id;
        *count = 1;
        return RESULT_OK;
    }

    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }
    Result r = tree_snapshot(id, tree); /* Duyệt DFS chụp toàn bộ cây con dưới `id`. */
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        if (tree->entries[i].resource.owner_id == c->user_id) {
            ids[*count] = tree->entries[i].resource.id;
            *count = *count + 1;
        }
    }
    free(tree);
    return r;
}

/**
 * @brief Ghi chế độ chia sẻ mới của một mục vào DB.
 *
 * @param[in] id          Mục cần đổi.
 * @param[in] visibility  "PRIVATE", "SHARED" hoặc "PUBLIC".
 * @return RESULT_OK hoặc IO_ERROR.
 */
static Result save_visibility(int64_t id, const char *visibility) {
    sqlite3_stmt *stmt = db_prepare("UPDATE resources SET visibility = ? WHERE id = ?"); /* Chuẩn bị UPDATE visibility. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, visibility, -1, SQLITE_TRANSIENT); /* Gán chế độ mới ("PRIVATE"/"SHARED"/"PUBLIC") vào `?` 1. */
    sqlite3_bind_int64(stmt, 2, id);                              /* Gán ID tài nguyên vào `?` thứ 2. */
    return db_finish_write(stmt); /* Thực thi UPDATE và finalize statement. */
}

/**
 * @brief Xóa mọi quyền đã cấp trên một mục, dùng khi chuyển mục đó về PRIVATE.
 *
 * @param[in] id  Mục cần xóa quyền.
 * @return RESULT_OK (kể cả khi không có gì để xóa) hoặc IO_ERROR.
 */
static Result delete_all_grants(int64_t id) {
    sqlite3_stmt *stmt = db_prepare("DELETE FROM acl WHERE resource_id = ?"); /* Chuẩn bị DELETE mọi dòng ACL. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id); /* Gán ID tài nguyên cần xóa sạch ACL vào `?` thứ 1. */
    return db_finish_write(stmt); /* Thực thi DELETE và finalize statement. */
}

/**
 * @brief GET_ACL {id}: xem chế độ chia sẻ và những ai đang được cấp quyền.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id, visibility, entries:[{username, permissions}]}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_get_acl(Client *c, const cJSON *args, cJSON **data) {
    Resource item;
    Result r = read_owned_resource(c, args, &item); /* Kiểm tra đăng nhập, đọc id và xác nhận là chủ sở hữu. */
    if (r != RESULT_OK) {
        return r;
    }

    sqlite3_stmt *stmt = db_prepare("SELECT users.username, acl.permissions FROM acl " /* Lấy danh sách user được chia sẻ. */
                                    "JOIN users ON users.id = acl.user_id "
                                    "WHERE acl.resource_id = ? ORDER BY users.username");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, item.id); /* Gán ID tài nguyên cần xem ACL vào `?` thứ 1. */

    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    cJSON_AddStringToObject(*data, "visibility", visibility_name(item.visibility)); /* Đổi enum sang "PRIVATE"/"SHARED"/"PUBLIC". */
    cJSON *entries = cJSON_AddArrayToObject(*data, "entries");

    /* Mỗi lần sqlite3_step trả ROW là đọc được một người. */
    int step = sqlite3_step(stmt); /* Lấy dòng đầu tiên trong danh sách ACL. */
    while (step == SQLITE_ROW) {
        cJSON *entry = cJSON_CreateObject();
        cJSON_AddStringToObject(entry, "username", (const char *)sqlite3_column_text(stmt, 0)); /* Đọc cột 0 (username). */
        cJSON_AddNumberToObject(entry, "permissions", sqlite3_column_int(stmt, 1));             /* Đọc cột 1 (quyền 1..7). */
        cJSON_AddItemToArray(entries, entry);
        step = sqlite3_step(stmt); /* Chuyển sang dòng tiếp theo (trả SQLITE_DONE khi hết). */
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi duyệt hết bảng. */
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief SET_VISIBILITY {id, visibility, recursive?}: đổi sang PRIVATE, SHARED hoặc PUBLIC.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data) {
    /* 1. Đọc và kiểm tra tham số. */
    Resource item;
    Result r = read_owned_resource(c, args, &item); /* Kiểm tra chủ sở hữu mục cần đổi visibility. */
    if (r != RESULT_OK) {
        return r;
    }
    const char *visibility = json_text(args, "visibility"); /* Lấy chuỗi visibility mới từ args. */
    if (visibility == NULL ||
        (strcmp(visibility, "PRIVATE") != 0 && strcmp(visibility, "SHARED") != 0 &&
         strcmp(visibility, "PUBLIC") != 0)) {
        return BAD_REQUEST;
    }
    int64_t ids[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, item.id, ids, &count); /* Lấy 1 mục hoặc cả cây của chủ (nếu recursive=true). */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Đổi tất cả trong một transaction: hoặc cả cây đổi, hoặc không mục nào đổi. */
    r = db_begin(); /* Mở transaction SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        r = save_visibility(ids[i], visibility); /* Cập nhật cột visibility trong bảng resources. */
        if (r == RESULT_OK && strcmp(visibility, "PRIVATE") == 0) {
            r = delete_all_grants(ids[i]); /* Thôi chia sẻ thì xóa hết quyền đã cấp. */
        }
    }
    r = db_end(r); /* COMMIT nếu mọi câu ghi OK, ngược lại ROLLBACK. */
    if (r != RESULT_OK) {
        return r;
    }
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    return RESULT_OK;
}

/**
 * @brief GRANT {id, username, permissions, recursive?}: cấp quyền cho một người.
 *
 * Đã cấp trước đó thì ghi đè. Mục được cấp quyền tự chuyển sang SHARED.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh; `permissions` từ 1 tới 7.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_grant(Client *c, const cJSON *args, cJSON **data) {
    /* 1. Đọc và kiểm tra tham số. */
    Resource item;
    Result r = read_owned_resource(c, args, &item); /* Kiểm tra chủ sở hữu mục cần chia sẻ. */
    if (r != RESULT_OK) {
        return r;
    }
    int64_t permissions = 0;
    if (!json_id(args, "permissions", &permissions) || permissions > 7) { /* Đọc quyền r/w/x trong khoảng 1..7. */
        return BAD_REQUEST;
    }
    int64_t user_id = 0;
    r = read_target_user(args, &user_id); /* Tra username người nhận quyền sang user_id. */
    if (r != RESULT_OK) {
        return r;
    }
    if (user_id == c->user_id) {
        return BAD_REQUEST; /* Chủ đã có mọi quyền, cấp cho chính mình là vô nghĩa. */
    }
    int64_t ids[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, item.id, ids, &count); /* Lấy danh sách mục áp dụng (1 mục hoặc cả cây). */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Với mỗi mục: ghi một dòng vào bảng acl rồi chuyển sang SHARED. */
    r = db_begin(); /* Mở transaction SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        sqlite3_stmt *stmt = db_prepare( /* Ghi đè quyền (resource_id, user_id) trong bảng acl. */
            "INSERT OR REPLACE INTO acl(resource_id, user_id, permissions) VALUES(?, ?, ?)");
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* ROLLBACK toàn bộ transaction. */
        }
        sqlite3_bind_int64(stmt, 1, ids[i]);      /* Gán ID tài nguyên vào `?` thứ 1. */
        sqlite3_bind_int64(stmt, 2, user_id);     /* Gán ID người được cấp quyền vào `?` thứ 2. */
        sqlite3_bind_int64(stmt, 3, permissions); /* Gán bitmask quyền (1..7) vào `?` thứ 3. */
        r = db_finish_write(stmt); /* Thực thi ghi ACL và finalize statement. */
        if (r == RESULT_OK) {
            r = save_visibility(ids[i], "SHARED"); /* Chuyển visibility mục sang SHARED. */
        }
    }
    r = db_end(r); /* COMMIT nếu xong hết, ngược lại ROLLBACK. */
    if (r != RESULT_OK) {
        return r;
    }
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    return RESULT_OK;
}

/**
 * @brief REVOKE {id, username, recursive?}: thu hồi quyền của một người.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK (kể cả khi người đó chưa được cấp), UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND,
 *         FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_revoke(Client *c, const cJSON *args, cJSON **data) {
    /* 1. Đọc và kiểm tra tham số. */
    Resource item;
    Result r = read_owned_resource(c, args, &item); /* Kiểm tra chủ sở hữu mục cần thu hồi quyền. */
    if (r != RESULT_OK) {
        return r;
    }
    int64_t user_id = 0;
    r = read_target_user(args, &user_id); /* Tra username người bị thu hồi sang user_id. */
    if (r != RESULT_OK) {
        return r;
    }
    int64_t ids[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, item.id, ids, &count); /* Lấy danh sách mục áp dụng (1 mục hoặc cả cây). */
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Xóa dòng quyền của người đó ở từng mục. */
    r = db_begin(); /* Mở transaction SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        sqlite3_stmt *stmt = db_prepare("DELETE FROM acl WHERE resource_id = ? AND user_id = ?"); /* Xóa quyền user khỏi mục. */
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* ROLLBACK transaction. */
        }
        sqlite3_bind_int64(stmt, 1, ids[i]);  /* Gán ID tài nguyên vào `?` thứ 1. */
        sqlite3_bind_int64(stmt, 2, user_id); /* Gán ID người bị thu hồi quyền vào `?` thứ 2. */
        r = db_finish_write(stmt); /* Thực thi DELETE và finalize statement. */
    }
    r = db_end(r); /* COMMIT nếu thành công, ngược lại ROLLBACK. */
    if (r != RESULT_OK) {
        return r;
    }
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    return RESULT_OK;
}
