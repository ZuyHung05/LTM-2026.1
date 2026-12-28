/*
 * Tìm kiếm: SEARCH, LIST_SHARED, LIST_PUBLIC.
 *
 * Ba lệnh chỉ khác nhau ở câu SQL chọn ứng viên. Phần còn lại (lọc quyền, dựng đường dẫn,
 * phân trang) giống nhau và nằm trong read_page().
 */
#include "search.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
#include "resource.h"
#include <string.h>

#define PATH_SIZE 1024

/**
 * @brief Dựng đường dẫn hiển thị như "/tailieu/ltm/bai1.pdf" bằng cách đi ngược lên các thư mục cha.
 *
 * Gặp mục người khác chia sẻ thì dừng, để không lộ tên các thư mục riêng tư phía trên của họ.
 *
 * @param[in]  item     Mục cần dựng đường dẫn.
 * @param[in]  user_id  Người đang tìm.
 * @param[out] out      Nhận đường dẫn; quá dài thì phần đầu được thay bằng "/...".
 * @return RESULT_OK hoặc lỗi đọc DB.
 */
static Result logical_path(const Resource *item, int64_t user_id, char out[PATH_SIZE]) {
    out[0] = '\0';
    Resource current = *item;
    while (current.parent_id > 0) { /* Thư mục root không hiện trong đường dẫn. */
        size_t name_len = strlen(current.name);
        size_t old_len = strlen(out);

        /* 1. Không đủ chỗ: giữ phần cuối, thay mọi thứ phía trên bằng "/...". */
        if (name_len + old_len + 2 > PATH_SIZE - 4) {
            memmove(out + 4, out, old_len + 1);
            memcpy(out, "/...", 4);
            return RESULT_OK;
        }

        /* 2. Đẩy chuỗi cũ sang phải rồi chèn "/ten" vào đầu. +1 để mang theo ký tự '\0'. */
        memmove(out + name_len + 1, out, old_len + 1);
        out[0] = '/';
        memcpy(out + 1, current.name, name_len);

        /* 3. Đây là mục người khác chia sẻ: không đi lên nữa. */
        if (current.owner_id != user_id && current.visibility != PRIVATE) {
            return RESULT_OK;
        }
        Result r = resource_get(current.parent_id, &current); /* Đọc metadata thư mục cha để leo tiếp lên trên. */
        if (r != RESULT_OK) {
            return r;
        }
    }
    return RESULT_OK;
}

/**
 * @brief Đưa một ứng viên vào kết quả nếu người dùng có quyền xem.
 *
 * @param[in]     user_id  Người đang tìm.
 * @param[in]     id       ID ứng viên.
 * @param[in]     owner    Username của chủ sở hữu.
 * @param[in,out] items    Mảng JSON kết quả.
 * @return RESULT_OK (kể cả khi bỏ qua vì không có quyền) hoặc lỗi đọc DB.
 */
static Result add_result(int64_t user_id, int64_t id, const char *owner, cJSON *items) {
    Resource item;
    Result r = resource_get(id, &item); /* Lấy metadata đầy đủ của ứng viên từ SQLite. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 1. Không có quyền thì lặng lẽ bỏ qua, không để lộ là mục này tồn tại. */
    Action action = ACTION_READ;
    if (item.kind == RESOURCE_DIR) {
        action = ACTION_LIST;
    }
    r = acl_can(user_id, id, action); /* Kiểm tra user có quyền đọc/liệt kê mục này không. */
    if (r == FORBIDDEN) {
        return RESULT_OK;
    }
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Lấy đường dẫn và quyền của người đang xem. */
    char path[PATH_SIZE];
    r = logical_path(&item, user_id, path); /* Dựng đường dẫn logic "/cha/ten" (dừng ở điểm chia sẻ). */
    if (r != RESULT_OK) {
        return r;
    }
    int permissions = 0;
    r = resource_permissions(user_id, &item, &permissions); /* Tính bitmask r/w/x hiệu lực cho UI hiển thị nút. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Mục người khác chia sẻ: giấu luôn ID thư mục cha của họ. */
    if (item.owner_id != user_id && item.visibility != PRIVATE) {
        item.parent_id = 0;
    }
    cJSON *obj = resource_json(&item, permissions); /* Chuyển struct Resource sang JSON (không lộ storage_key). */
    cJSON_AddStringToObject(obj, "owner", owner);
    cJSON_AddStringToObject(obj, "logical_path", path);
    cJSON_AddItemToArray(items, obj);
    return RESULT_OK;
}

/**
 * @brief Chạy câu SQL tìm ứng viên và trả một trang kết quả.
 *
 * Câu SQL phải trả hai cột (id, username của chủ) và dùng `?2` cho after_id, `?3` cho số dòng.
 *
 * @param[in]  c     Kết nối đã đăng nhập.
 * @param[in]  args  Tham số `{limit?, after_id?}`.
 * @param[in]  stmt  Câu lệnh đã bind `?1`; hàm luôn tự finalize. Có thể NULL nếu prepare lỗi.
 * @param[out] data  Nhận `{items, next_after_id}`.
 * @return RESULT_OK, BAD_REQUEST nếu tham số trang sai, hoặc lỗi đọc DB.
 */
static Result read_page(Client *c, const cJSON *args, sqlite3_stmt *stmt, cJSON **data) {
    if (stmt == NULL) {
        return IO_ERROR;
    }

    /* 1. Xin dư một dòng (limit + 1) để biết còn trang sau hay không. */
    int limit = 0;
    int64_t after_id = 0;
    if (!page_args(args, 50, &limit, &after_id)) { /* Đọc limit (tối đa 50) và con trỏ after_id từ JSON. */
        sqlite3_finalize(stmt);
        return BAD_REQUEST;
    }
    sqlite3_bind_int64(stmt, 2, after_id); /* Gán con trỏ trang trước vào `?2` (r.id > ?2). */
    sqlite3_bind_int(stmt, 3, limit + 1);  /* Gán số dòng cần lấy + 1 vào `?3` (LIMIT ?3) để biết còn trang sau. */

    /* 2. Xét từng ứng viên. count đếm cả mục bị bỏ qua, nên một trang có thể ít hơn limit mục. */
    *data = cJSON_CreateObject();
    cJSON *items = cJSON_AddArrayToObject(*data, "items");
    Result r = RESULT_OK;
    int64_t last_id = 0;
    int count = 0;
    int step = sqlite3_step(stmt); /* Lấy dòng ứng viên đầu tiên. */
    while (r == RESULT_OK && step == SQLITE_ROW && count < limit) {
        last_id = sqlite3_column_int64(stmt, 0); /* Đọc cột 0 (resource id). */
        r = add_result(c->user_id, last_id, (const char *)sqlite3_column_text(stmt, 1), items); /* Cột 1 là username chủ; lọc ACL và thêm vào items. */
        count++;
        step = sqlite3_step(stmt); /* Đọc dòng ứng viên tiếp theo. */
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi đọc xong trang. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. DONE: đã hết, không còn trang sau. ROW: đang đứng ở dòng dư, còn trang sau. */
    if (step == SQLITE_DONE) {
        last_id = 0;
    } else if (step != SQLITE_ROW) {
        return IO_ERROR;
    }
    add_next_cursor(*data, last_id); /* Ghi trường next_after_id (hoặc null nếu đã hết trang). */
    return RESULT_OK;
}

/**
 * @brief SEARCH {query, limit?, after_id?}: tìm mục có tên chứa `query`.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{items, next_after_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_search(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    const char *query = json_text(args, "query"); /* Đọc từ khóa tìm kiếm dạng chuỗi từ JSON args. */
    if (query == NULL || strlen(query) < 1 || strlen(query) > 255) {
        return BAD_REQUEST;
    }

    /* 1. Đổi từ khóa thành mẫu LIKE "%tukhoa%". Trong LIKE, % và _ là ký tự đại diện, nên nếu
     *    người dùng gõ chúng thì phải thêm dấu \ phía trước để tìm đúng ký tự đó. */
    char pattern[2 * 255 + 3]; /* Xấu nhất: mọi ký tự đều thêm \, cộng hai dấu % và '\0'. */
    size_t pos = 0;
    pattern[pos++] = '%';
    for (size_t i = 0; query[i] != '\0'; ++i) {
        if (query[i] == '%' || query[i] == '_' || query[i] == '\\') {
            pattern[pos++] = '\\';
        }
        pattern[pos++] = query[i];
    }
    pattern[pos++] = '%';
    pattern[pos] = '\0';

    /* 2. Tìm trong mọi tài nguyên; read_page() sẽ bỏ những mục người dùng không có quyền xem. */
    sqlite3_stmt *stmt = db_prepare("SELECT r.id, u.username FROM resources r " /* Biên dịch SQL tìm theo tên. */
                                    "JOIN users u ON u.id = r.owner_id "
                                    "WHERE r.parent_id IS NOT NULL AND r.name LIKE ?1 ESCAPE '\\' "
                                    "AND r.id > ?2 ORDER BY r.id LIMIT ?3");
    if (stmt != NULL) {
        sqlite3_bind_text(stmt, 1, pattern, -1, SQLITE_TRANSIENT); /* Gán mẫu LIKE "%tukhoa%" vào `?1`. */
    }
    return read_page(c, args, stmt, data); /* Lọc ACL, dựng đường dẫn và đóng gói 1 trang kết quả. */
}

/**
 * @brief LIST_SHARED {limit?, after_id?}: các mục người khác chia sẻ trực tiếp cho mình.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{items, next_after_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_shared(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    /* Mục được chia sẻ cho mình là mục không PRIVATE và có dòng quyền riêng trong bảng acl. */
    sqlite3_stmt *stmt = db_prepare("SELECT r.id, u.username FROM resources r " /* Biên dịch SQL lấy mục có quyền ACL với user. */
                                    "JOIN users u ON u.id = r.owner_id "
                                    "JOIN acl a ON a.resource_id = r.id AND a.user_id = ?1 "
                                    "WHERE r.parent_id IS NOT NULL AND r.visibility <> 'PRIVATE' "
                                    "AND r.owner_id <> ?1 AND r.id > ?2 ORDER BY r.id LIMIT ?3");
    if (stmt != NULL) {
        sqlite3_bind_int64(stmt, 1, c->user_id); /* Gán ID user đang đăng nhập vào `?1` để lọc mục được chia sẻ cho mình. */
    }
    return read_page(c, args, stmt, data); /* Lọc ACL, dựng đường dẫn và đóng gói 1 trang kết quả. */
}

/**
 * @brief LIST_PUBLIC {limit?, after_id?}: mọi mục PUBLIC trên server.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận `{items, next_after_id}`.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_list_public(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    /* Câu này không cần ?1, vẫn giữ ?2 và ?3 để read_page() bind giống hai lệnh kia. */
    sqlite3_stmt *stmt = db_prepare("SELECT r.id, u.username FROM resources r " /* Biên dịch SQL lấy mục PUBLIC. */
                                    "JOIN users u ON u.id = r.owner_id "
                                    "WHERE r.parent_id IS NOT NULL AND r.visibility = 'PUBLIC' "
                                    "AND r.id > ?2 ORDER BY r.id LIMIT ?3");
    return read_page(c, args, stmt, data); /* Lọc ACL, dựng đường dẫn và đóng gói 1 trang kết quả. */
}
