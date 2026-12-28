/*
 * Phân quyền. Phần 1 trả lời câu hỏi "có được phép không" (acl_can), mọi lệnh khác đều gọi vào đây.
 * Phần 2 là các lệnh thay đổi quyền: GET_ACL, SET_VISIBILITY, GRANT, REVOKE.
 *
 * Luật: chủ có mọi quyền. PRIVATE: chỉ chủ. SHARED: xem bảng acl. PUBLIC: mọi người có quyền
 * public_permissions (mặc định r cho file, r+x cho thư mục) hợp với quyền riêng trong bảng acl.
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
        return PERM_R; /* r = 4 (nhị phân 100): quyền đọc nội dung file. */
    case ACTION_TRAVERSE:
        return PERM_X; /* x = 1 (nhị phân 001): quyền bước vào/đi qua thư mục (giống cd). */
    case ACTION_LIST:
        return PERM_R | PERM_X; /* 4 | 1 = 5: liệt kê thư mục cần cả đọc tên lẫn đi vào. */
    case ACTION_CREATE:
        return PERM_W | PERM_X; /* 2 | 1 = 3: tạo mới mục con cần ghi và đi vào thư mục cha. */
    case ACTION_WRITE:
    case ACTION_RENAME:
    case ACTION_DELETE:
    case ACTION_MOVE:
    case ACTION_SHARE:
        return PERM_W; /* w = 2 (nhị phân 010); riêng 4 quyền cuối còn bị chặn chủ ở acl_can. */
    default:
        return 0;
    }
}

/**
 * @brief Quyền Public mặc định theo loại tài nguyên (`r` cho file, `r+x` cho thư mục).
 *
 * @param[in] kind  Loại tài nguyên (`RESOURCE_FILE` hoặc `RESOURCE_DIR`).
 * @return Bitmask quyền mặc định.
 */
static int default_public_perm(ResourceKind kind) {
    if (kind == RESOURCE_DIR) {
        return PERM_R | PERM_X;
    }
    return PERM_R;
}

/**
 * @brief Trả về bitmask quyền Public hiệu lực của một mục (0 nếu không ở chế độ PUBLIC).
 *
 * @param[in] item  Tài nguyên cần lấy quyền Public.
 * @return Bitmask quyền Public (0..7).
 */
static int effective_public_perm(const Resource *item) {
    if (item->visibility != PUBLIC) {
        return 0;
    }
    if (item->public_permissions > 0) {
        return item->public_permissions;
    }
    return default_public_perm(item->kind);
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
    /* Bước 1: Chủ sở hữu luôn có toàn quyền; mục PRIVATE thì người ngoài bị từ chối ngay. */
    if (item->owner_id == user_id) {
        return RESULT_OK;
    }
    if (item->visibility == PRIVATE) {
        return FORBIDDEN;
    }

    /* Bước 2: Khởi tạo quyền từ chế độ PUBLIC (nếu có), sau đó tra thêm bảng acl để hợp bit. */
    int have = effective_public_perm(item); /* Lấy quyền nền Public (0 nếu mục đang SHARED). */
    sqlite3_stmt *stmt =
        db_prepare("SELECT permissions FROM acl WHERE resource_id = ? AND user_id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    /* Bước 3: Gán (resource_id, user_id), chạy truy vấn và gộp quyền riêng bằng phép OR (|). */
    sqlite3_bind_int64(stmt, 1, item->id); /* Gán ID tài nguyên vào dấu ? thứ 1. */
    sqlite3_bind_int64(stmt, 2, user_id);  /* Gán ID người dùng vào dấu ? thứ 2. */
    int step = sqlite3_step(stmt);         /* Thực thi SELECT lấy tối đa 1 dòng quyền riêng. */
    if (step == SQLITE_ROW) {
        have |= sqlite3_column_int(stmt, 0); /* Phép OR (|=): gộp quyền Share riêng vào Public. */
    }
    sqlite3_finalize(stmt); /* Hủy statement ngay sau khi đọc xong tránh rò rỉ RAM SQLite. */
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* Bước 4: Dùng phép AND (&) kiểm tra tất cả các bit yêu cầu trong need đều có mặt ở have. */
    if ((have & need) == need) { /* Giữ lại các bit chung; bằng đúng need nghĩa là đủ mọi quyền. */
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
    /* Bước 1: Đọc metadata của tài nguyên đích từ SQLite (không tồn tại -> NOT_FOUND). */
    Resource item;
    Result r = resource_get(resource_id, &item);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 2: Chặn 4 thao tác định đoạt (RENAME/DELETE/MOVE/SHARE) nếu không phải chủ sở hữu. */
    int owner_only = (action == ACTION_RENAME || action == ACTION_DELETE ||
                      action == ACTION_MOVE || action == ACTION_SHARE);
    if (owner_only && item.owner_id != user_id) {
        return FORBIDDEN;
    }

    /* Bước 3: Quy đổi action sang bitmask quyền cần thiết (r/w/x). */
    int need = action_perm(action);
    if (need == 0) {
        return FORBIDDEN;
    }
    /* Bước 4: Lặp kiểm quyền tại nút hiện tại, rồi leo ngược lên các thư mục cha với PERM_X. */
    while (1) {
        r = check_one(user_id, &item, need);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 5: Điểm dừng Direct Mount (chạm mục người khác chia sẻ trực tiếp) hoặc chạm root. */
        if (item.owner_id != user_id || item.parent_id == 0) { /* Dừng leo, không xét cha PRIVATE. */
            return RESULT_OK;
        }
        r = resource_get(item.parent_id, &item); /* Tải metadata thư mục cha để xét vòng kế tiếp. */
        if (r != RESULT_OK) {
            return r;
        }
        need = PERM_X; /* Với các thư mục cha phía trên chỉ cần quyền đi qua (x = 1). */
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
    /* Bước 1: Kiểm tra phiên đã đăng nhập và tham số id hợp lệ. */
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t id = 0;
    if (!json_id(args, "id", &id)) {
        return BAD_REQUEST;
    }
    /* Bước 2: Đọc tài nguyên từ DB và chặn mọi thao tác chia sẻ trên thư mục gốc root. */
    Result r = resource_get(id, out);
    if (r != RESULT_OK) {
        return r;
    }
    if (out->parent_id == 0) { /* parent_id == 0 (NULL trong SQLite) là thư mục gốc root -> chặn. */
        return FORBIDDEN;
    }
    /* Bước 3: Xác nhận người gọi đúng là chủ sở hữu (ACTION_SHARE chỉ chủ mới được phép). */
    return acl_can(c->user_id, id, ACTION_SHARE);
}

/**
 * @brief Đổi `username` trong tham số thành ID người dùng.
 *
 * @param[in]  args     Tham số có trường `username`.
 * @param[out] user_id  Nhận ID.
 * @return RESULT_OK, BAD_REQUEST nếu thiếu, NOT_FOUND nếu không có người này, hoặc IO_ERROR.
 */
static Result read_target_user(const cJSON *args, int64_t *user_id) {
    /* Bước 1: Đọc chuỗi username từ JSON args. */
    const char *username = json_text(args, "username");
    if (username == NULL) {
        return BAD_REQUEST;
    }
    /* Bước 2: Tra bảng users lấy id tương ứng (SQLITE_TRANSIENT để SQLite tự chép chuỗi an toàn). */
    sqlite3_stmt *stmt = db_prepare("SELECT id FROM users WHERE username = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    Result r = IO_ERROR;
    if (step == SQLITE_ROW) {
        *user_id = sqlite3_column_int64(stmt, 0); /* Cột 0 là users.id tìm thấy. */
        r = RESULT_OK;
    } else if (step == SQLITE_DONE) {
        r = NOT_FOUND; /* Chạy hết bảng không có dòng nào khớp -> người dùng không tồn tại. */
    }
    sqlite3_finalize(stmt);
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
 * @param[in]  item   Mục gốc đã đọc từ DB.
 * @param[out] ids    Mảng TREE_MAX phần tử nhận danh sách ID.
 * @param[out] kinds  Mảng tùy chọn nhận loại FILE/DIR tương ứng (có thể NULL).
 * @param[out] count  Nhận số phần tử.
 * @return RESULT_OK, TOO_LARGE nếu cây quá lớn, hoặc IO_ERROR.
 */
static Result list_targets(Client *c, const cJSON *args, const Resource *item,
                           int64_t ids[TREE_MAX], ResourceKind *kinds, int *count) {
    /* Bước 1: Nếu không gửi recursive: true thì chỉ trả đúng 1 mục gốc đang thao tác. */
    *count = 0;
    if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "recursive"))) {
        ids[0] = item->id;
        if (kinds != NULL) {
            kinds[0] = item->kind;
        }
        *count = 1;
        return RESULT_OK;
    }

    /* Bước 2: Cấp phát TreeSnapshot (~2.7 MB) trên heap để tránh tràn stack rồi chụp cây DFS. */
    TreeSnapshot *tree = malloc(sizeof(*tree)); /* Cấp phát trên heap, tuyệt đối không để stack. */
    if (tree == NULL) {
        return IO_ERROR;
    }
    Result r = tree_snapshot(item->id, tree); /* Chụp toàn bộ cây con tối đa 5000 mục (DFS). */
    /* Bước 3: Chỉ lọc những mục thuộc chủ sở hữu hiện tại, giữ nguyên file người khác tạo. */
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        if (tree->entries[i].resource.owner_id == c->user_id) { /* Bỏ qua đồ của user khác. */
            ids[*count] = tree->entries[i].resource.id;
            if (kinds != NULL) {
                kinds[*count] = tree->entries[i].resource.kind;
            }
            *count = *count + 1;
        }
    }
    free(tree); /* Giải phóng ngay 2.7 MB heap sau khi đã lọc xong mảng ID gọn nhẹ. */
    return r;
}

/**
 * @brief Ghi chế độ chia sẻ và quyền Public mới của một mục vào DB.
 *
 * @param[in] id                  Mục cần đổi.
 * @param[in] visibility          "PRIVATE", "SHARED" hoặc "PUBLIC".
 * @param[in] public_permissions  Quyền công khai (1..7 khi PUBLIC, 0 khi PRIVATE/SHARED).
 * @return RESULT_OK hoặc IO_ERROR.
 */
static Result save_visibility(int64_t id, const char *visibility, int public_permissions) {
    sqlite3_stmt *stmt =
        db_prepare("UPDATE resources SET visibility = ?, public_permissions = ? WHERE id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, visibility, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, public_permissions);
    sqlite3_bind_int64(stmt, 3, id);
    return db_finish_write(stmt);
}

/**
 * @brief Chuyển mục từ `PRIVATE` sang `SHARED` khi cấp quyền riêng; giữ nguyên nếu đang `PUBLIC`.
 *
 * @param[in] id  Mục vừa được cấp quyền trong bảng `acl`.
 * @return RESULT_OK hoặc IO_ERROR.
 */
static Result promote_private_to_shared(int64_t id) {
    sqlite3_stmt *stmt =
        db_prepare("UPDATE resources SET visibility = 'SHARED' WHERE id = ? AND visibility = "
                   "'PRIVATE'");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);
    return db_finish_write(stmt);
}

/**
 * @brief Xóa mọi quyền đã cấp trên một mục, dùng khi chuyển mục đó về PRIVATE.
 *
 * @param[in] id  Mục cần xóa quyền.
 * @return RESULT_OK (kể cả khi không có gì để xóa) hoặc IO_ERROR.
 */
static Result delete_all_grants(int64_t id) {
    sqlite3_stmt *stmt = db_prepare("DELETE FROM acl WHERE resource_id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, id);
    return db_finish_write(stmt);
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
    /* Bước 1: Kiểm tra người gọi là chủ sở hữu của mục này (cấm trên root). */
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 2: Truy vấn JOIN bảng acl và users để lấy danh sách (username, permissions). */
    sqlite3_stmt *stmt = db_prepare("SELECT users.username, acl.permissions FROM acl "
                                    "JOIN users ON users.id = acl.user_id "
                                    "WHERE acl.resource_id = ? ORDER BY users.username");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, item.id);

    /* Bước 3: Khởi tạo JSON kết quả gồm id, visibility, public_permissions và mảng entries. */
    *data = cJSON_CreateObject(); /* Tạo object JSON gắn vào *data để command.c đóng gói RESPONSE. */
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    cJSON_AddStringToObject(*data, "visibility", visibility_name(item.visibility));
    cJSON_AddNumberToObject(*data, "public_permissions", (double)effective_public_perm(&item));
    cJSON *entries = cJSON_AddArrayToObject(*data, "entries"); /* Mảng danh sách người được share. */

    /* Bước 4: Đọc từng dòng kết quả (SQLITE_ROW) đưa vào mảng entries tới khi hết (SQLITE_DONE). */
    int step = sqlite3_step(stmt);
    while (step == SQLITE_ROW) {
        cJSON *entry = cJSON_CreateObject();
        const char *username = (const char *)sqlite3_column_text(stmt, 0); /* Đọc cột 0: username. */
        cJSON_AddStringToObject(entry, "username", username);
        cJSON_AddNumberToObject(entry, "permissions",
                                sqlite3_column_int(stmt, 1)); /* Đọc cột 1: bitmask 1..7. */
        cJSON_AddItemToArray(entries, entry);
        step = sqlite3_step(stmt); /* Nhảy sang dòng tiếp theo trong bảng acl. */
    }
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief SET_VISIBILITY {id, visibility, permissions?, recursive?}: đổi sang PRIVATE/SHARED/PUBLIC.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh; `permissions` (1..7) tùy chọn khi đổi sang PUBLIC.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_set_visibility(Client *c, const cJSON *args, cJSON **data) {
    /* Bước 1: Kiểm tra người gọi là chủ sở hữu và tham số visibility thuộc 3 chế độ hợp lệ. */
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) {
        return r;
    }
    const char *visibility = json_text(args, "visibility");
    if (visibility == NULL ||
        (strcmp(visibility, "PRIVATE") != 0 && strcmp(visibility, "SHARED") != 0 &&
         strcmp(visibility, "PUBLIC") != 0)) {
        return BAD_REQUEST;
    }
    /* Bước 2: Nếu có truyền permissions thì chỉ hợp lệ khi visibility là PUBLIC và giá trị 1..7. */
    int is_public = (strcmp(visibility, "PUBLIC") == 0);
    int has_pub_perm = 0;
    int64_t pub_perm = 0;
    if (cJSON_GetObjectItemCaseSensitive(args, "permissions") != NULL) {
        if (!is_public || !json_id(args, "permissions", &pub_perm) || pub_perm > 7) {
            return BAD_REQUEST;
        }
        has_pub_perm = 1;
    }
    /* Bước 3: Lập danh sách mục cần đổi (1 mục hoặc cả cây của chủ nếu recursive: true). */
    int64_t ids[TREE_MAX];
    ResourceKind kinds[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, &item, ids, kinds, &count);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 4: Chạy toàn bộ cập nhật trong 1 transaction (PUBLIC lưu quyền, PRIVATE xóa sạch acl). */
    r = db_begin(); /* Mở transaction SQLite (BEGIN): lỗi giữa chừng sẽ hoàn tác toàn bộ. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        int perm = 0;
        if (is_public) {
            perm = has_pub_perm ? (int)pub_perm : default_public_perm(kinds[i]);
        }
        r = save_visibility(ids[i], visibility, perm); /* Ghi visibility + public_permissions mới. */
        if (r == RESULT_OK && strcmp(visibility, "PRIVATE") == 0) {
            r = delete_all_grants(ids[i]); /* Chỉ xóa bảng acl khi đóng về PRIVATE. */
        }
    }
    /* Bước 5: COMMIT nếu mọi câu ghi đều OK, ngược lại ROLLBACK rồi trả {id}. */
    r = db_end(r); /* r == RESULT_OK -> COMMIT; r != RESULT_OK -> ROLLBACK. */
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
 * Đã cấp trước đó thì ghi đè. Nếu mục đang PRIVATE thì chuyển sang SHARED; nếu đang PUBLIC thì giữ
 * nguyên PUBLIC để chia sẻ công khai và chia sẻ riêng tồn tại đồng thời.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh; `permissions` từ 1 tới 7.
 * @param[out] data  Nhận `{id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_grant(Client *c, const cJSON *args, cJSON **data) {
    /* Bước 1: Kiểm tra chủ sở hữu, bitmask permissions (1..7) và tra user_id người nhận. */
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) {
        return r;
    }
    int64_t permissions = 0;
    if (!json_id(args, "permissions", &permissions) || permissions > 7) {
        return BAD_REQUEST;
    }
    int64_t user_id = 0;
    r = read_target_user(args, &user_id);
    if (r != RESULT_OK) {
        return r;
    }
    /* Bước 2: Chặn tự cấp quyền cho chính mình (chủ sở hữu luôn có sẵn toàn quyền). */
    if (user_id == c->user_id) {
        return BAD_REQUEST;
    }
    /* Bước 3: Lập danh sách mục cần cấp (1 mục hoặc cả cây của chủ nếu recursive: true). */
    int64_t ids[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, &item, ids, NULL, &count);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 4: Mở transaction, ghi đè dòng quyền trong acl và nâng PRIVATE -> SHARED (giữ PUBLIC). */
    r = db_begin(); /* Bắt đầu transaction SQLite (BEGIN). */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        sqlite3_stmt *stmt = db_prepare(
            "INSERT OR REPLACE INTO acl(resource_id, user_id, permissions) VALUES(?, ?, ?)");
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* Lỗi biên dịch SQL -> ROLLBACK ngay toàn bộ transaction. */
        }
        sqlite3_bind_int64(stmt, 1, ids[i]);      /* ?1: ID tài nguyên đang cấp quyền. */
        sqlite3_bind_int64(stmt, 2, user_id);     /* ?2: ID người nhận quyền. */
        sqlite3_bind_int64(stmt, 3, permissions); /* ?3: bitmask quyền 1..7. */
        r = db_finish_write(stmt);                /* Thực thi ghi và tự finalize statement. */
        if (r == RESULT_OK) {
            r = promote_private_to_shared(ids[i]); /* PRIVATE -> SHARED; đang PUBLIC thì giữ nguyên. */
        }
    }
    /* Bước 5: COMMIT hoặc ROLLBACK rồi trả {id}. */
    r = db_end(r);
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
    /* Bước 1: Kiểm tra chủ sở hữu, tra user_id người bị thu hồi và lập danh sách mục. */
    Resource item;
    Result r = read_owned_resource(c, args, &item);
    if (r != RESULT_OK) {
        return r;
    }
    int64_t user_id = 0;
    r = read_target_user(args, &user_id);
    if (r != RESULT_OK) {
        return r;
    }
    int64_t ids[TREE_MAX];
    int count = 0;
    r = list_targets(c, args, &item, ids, NULL, &count);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 2: Xóa dòng quyền riêng trong bảng acl (không đụng tới quyền PUBLIC của mục). */
    r = db_begin(); /* Bắt đầu transaction SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; r == RESULT_OK && i < count; ++i) {
        sqlite3_stmt *stmt = db_prepare("DELETE FROM acl WHERE resource_id = ? AND user_id = ?");
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* Lỗi SQL -> ROLLBACK ngay toàn bộ các mục trước đó. */
        }
        sqlite3_bind_int64(stmt, 1, ids[i]);  /* ?1: ID tài nguyên cần gỡ quyền riêng. */
        sqlite3_bind_int64(stmt, 2, user_id); /* ?2: ID người dùng bị thu hồi quyền. */
        r = db_finish_write(stmt);
    }
    /* Bước 3: COMMIT hoặc ROLLBACK rồi trả {id}. */
    r = db_end(r);
    if (r != RESULT_OK) {
        return r;
    }
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)item.id);
    return RESULT_OK;
}
