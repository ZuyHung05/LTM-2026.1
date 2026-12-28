/*
 * Truyền cả thư mục. Manifest là danh sách đường dẫn các mục trong thư mục, chia thành nhiều trang.
 *
 *   Tải lên:   MANIFEST_PAGE tạo sẵn thư mục, trả ID nơi đặt từng file; client UPLOAD từng file.
 *   Tải xuống: GET_MANIFEST trả danh sách đường dẫn; client tự tạo thư mục rồi DOWNLOAD từng file.
 */
#include "manifest.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATH_CAP 4096
#define PAGE_BYTES 14000 /* Nhỏ hơn CONTROL_MAX (16384) để cả trang JSON vừa trong một frame. */

/* ==================== 1. Tải cây thư mục lên (MANIFEST_PAGE) ==================== */

/**
 * @brief Tìm thư mục con theo tên trong `parent_id` trên SQLite.
 *
 * @param[in]  parent_id  ID thư mục cha cần tìm bên trong.
 * @param[in]  name       Tên thư mục con cần tra cứu.
 * @param[out] id         Con trỏ nhận ID thư mục tìm thấy (thuộc caller).
 * @return RESULT_OK nếu thấy; NOT_FOUND nếu không tồn tại; IO_ERROR nếu lỗi SQLite.
 */
static Result find_folder(int64_t parent_id, const char *name, int64_t *id) {
    sqlite3_stmt *stmt =
        db_prepare("SELECT id FROM resources WHERE parent_id = ? AND name = ? AND kind = 'DIR'");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) {
        *id = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) {
        return RESULT_OK;
    }
    if (step == SQLITE_DONE) {
        return NOT_FOUND;
    }
    return IO_ERROR;
}

/**
 * @brief Đi theo đường dẫn `"a/b/ten"` từ `*folder_id` và dừng ở thư mục cha của mục cuối.
 *
 * @param[in,out] path       Bản sao đường dẫn; hàm thay dấu `'/'` bằng `'\0'`.
 * @param[in,out] folder_id  Vào là ID thư mục gốc, ra là ID thư mục cha chứa mục cuối.
 * @param[out]    name       Nhận con trỏ trỏ tới phần tên mục cuối trong `path`.
 * @return RESULT_OK nếu hợp lệ; NOT_FOUND nếu thiếu cha trung gian; BAD_REQUEST hoặc IO_ERROR.
 */
static Result walk_path(char *path, int64_t *folder_id, char **name) {
    /* Bước 1: Lặp tìm từng dấu '/' để tách tên thư mục trung gian và đi dần xuống trong SQLite. */
    char *slash;
    while ((slash = strchr(path, '/')) != NULL) {
        *slash = '\0'; /* Cắt chuỗi tạm tại dấu '/' để path chỉ còn tên 1 thư mục cha trung gian. */
        Result r = find_folder(*folder_id, path, folder_id); /* Cập nhật *folder_id xuống cấp con. */
        if (r != RESULT_OK) {
            return r;
        }
        path = slash + 1; /* Nhảy qua dấu '/' sang phần đường dẫn còn lại. */
    }
    /* Bước 2: Phần còn lại là tên mục cuối cùng; kiểm tra tính hợp lệ trước khi trả về. */
    *name = path;
    if (resource_valid_name(path)) { /* Chặn tên rỗng, ".", "..", ký tự lạ. */
        return RESULT_OK;
    }
    return BAD_REQUEST;
}

/**
 * @brief Xử lý 1 mục manifest: `DIR` thì tạo thư mục mới, `FILE` thì trả ID thư mục cha để upload.
 *
 * @param[in]  c          Kết nối client đã đăng nhập.
 * @param[in]  root_id    ID thư mục đích gốc của lệnh `MANIFEST_PAGE`.
 * @param[in]  entry      Object JSON `{path, kind}`.
 * @param[out] folder_id  Nhận ID thư mục vừa tạo (với DIR) hoặc ID thư mục cha (với FILE).
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
static Result add_entry(Client *c, int64_t root_id, const cJSON *entry, int64_t *folder_id) {
    const char *path = json_text(entry, "path");
    const char *kind = json_text(entry, "kind");
    if (path == NULL || kind == NULL || strlen(path) >= PATH_CAP) {
        return BAD_REQUEST;
    }

    /* 1. Đi theo đường dẫn tới thư mục cha. Phải chép ra mảng tạm vì walk_path() sửa dấu '/'. */
    char copy[PATH_CAP];
    char *name = NULL;
    strcpy(copy, path);
    *folder_id = root_id;
    Result r = walk_path(copy, folder_id, &name);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Kiểm quyền tạo mới (w+x) ở thư mục cha. Nếu là FILE thì chỉ cần trả ID thư mục cha. */
    r = acl_can(c->user_id, *folder_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }
    if (strcmp(kind, "FILE") == 0) {
        return RESULT_OK;
    }
    if (strcmp(kind, "DIR") != 0) {
        return BAD_REQUEST;
    }

    /* 3. Nếu là DIR thì đặt chỗ chống trùng tên rồi tạo thư mục (giữ được cả thư mục rỗng). */
    int slot = (int)(c - clients);
    int64_t parent_id = *folder_id;
    r = resource_reserve_name(parent_id, name, slot);
    if (r != RESULT_OK) {
        return r;
    }
    r = resource_mkdir(c->user_id, parent_id, name, folder_id);
    reservation_release(parent_id, name, slot);
    return r;
}

/**
 * @brief Xử lý `MANIFEST_PAGE {parent_id, entries:[{path, kind}]}` trong một transaction SQLite.
 *
 * Các mục cha phải đứng trước con; nếu một mục lỗi thì rollback cả trang.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `parent_id` và mảng `entries`.
 * @param[out] data  Nhận `{folder_ids:[...]}` tương ứng từng mục (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY, IO_ERROR.
 */
Result handle_manifest_page(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t root_id = 0;
    const cJSON *entries = cJSON_GetObjectItemCaseSensitive(args, "entries");
    if (!json_id(args, "parent_id", &root_id) || !cJSON_IsArray(entries)) {
        return BAD_REQUEST;
    }

    *data = cJSON_CreateObject();
    cJSON *ids = cJSON_AddArrayToObject(*data, "folder_ids");

    /* Gom cả trang vào một transaction: một mục lỗi thì hoàn tác toàn bộ thư mục của trang đó. */
    Result r = db_begin(); /* Mở transaction SQLite cho cả trang manifest. */
    if (r != RESULT_OK) {
        return r;
    }
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, entries) { /* Duyệt tuần tự từng mục (cha luôn đứng trước con). */
        int64_t folder_id = 0;
        r = add_entry(c, root_id, entry, &folder_id);
        if (r != RESULT_OK) {
            break; /* Dừng ngay khi gặp mục lỗi để db_end() bên dưới ROLLBACK cả trang. */
        }
        cJSON_AddItemToArray(ids, cJSON_CreateNumber((double)folder_id));
    }
    return db_end(r); /* OK -> COMMIT; lỗi -> ROLLBACK không để lại thư mục rác. */
}

/* ==================== 2. Tải cây thư mục xuống (GET_MANIFEST) ==================== */

/**
 * @brief Ghép đường dẫn tương đối `"goc/a/b"` cho mục thứ `index` trong `TreeSnapshot`.
 *
 * @param[in]  tree   Snapshot cây đã chụp theo thứ tự cha trước con.
 * @param[in]  index  Chỉ số mục cần dựng đường dẫn trong `tree->entries`.
 * @param[out] out    Bộ đệm `PATH_CAP` byte nhận đường dẫn kết quả (thuộc caller).
 * @return 1 nếu dựng thành công; 0 nếu đường dẫn vượt quá `PATH_CAP`.
 */
static int entry_path(const TreeSnapshot *tree, int index, char out[PATH_CAP]) {
    const TreeEntry *entry = &tree->entries[index];
    out[0] = '\0';
    /* Có cha thì dựng đường dẫn của cha trước (đệ quy), rồi nối thêm "/ten" của mục hiện tại. */
    if (entry->parent_index >= 0) {
        if (!entry_path(tree, entry->parent_index, out)) {
            return 0;
        }
        if (strlen(out) + 1 >= PATH_CAP) {
            return 0;
        }
        strcat(out, "/");
    }
    if (strlen(out) + strlen(entry->resource.name) >= PATH_CAP) {
        return 0;
    }
    strcat(out, entry->resource.name);
    return 1;
}

/**
 * @brief Đưa từng mục từ `*index` vào mảng `entries` cho tới khi gần chạm ngưỡng `PAGE_BYTES`.
 *
 * Kiểm quyền `acl_can()` cho từng mục; nếu thiếu quyền trả lỗi ngay thay vì bỏ sót âm thầm.
 *
 * @param[in]     c        Kết nối client yêu cầu manifest.
 * @param[in]     tree     Snapshot cây cần duyệt.
 * @param[in,out] index    Vị trí bắt đầu; được tăng tới vị trí đầu tiên chưa đưa vào trang.
 * @param[in,out] entries  Mảng JSON nhận các đối tượng `{id, path, kind, size}`.
 * @return RESULT_OK khi xong trang; FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
static Result fill_page(Client *c, const TreeSnapshot *tree, int *index, cJSON *entries) {
    size_t used = 0;
    char path[PATH_CAP];
    for (; *index < tree->count; ++*index) {
        const Resource *item = &tree->entries[*index].resource;
        Action action = ACTION_READ;
        if (item->kind == RESOURCE_DIR) {
            action = ACTION_LIST;
        }
        /* Nếu có mục bên trong không đủ quyền đọc thì báo FORBIDDEN ngay, tránh tải thiếu ngầm. */
        Result r = acl_can(c->user_id, item->id, action);
        if (r != RESULT_OK) {
            return r;
        }
        if (!entry_path(tree, *index, path)) { /* Ghép đường dẫn tương đối "goc/con/file". */
            return TOO_LARGE;
        }
        /* Nhân đôi độ dài vì ký tự đặc biệt như dấu " khi escape sang JSON chiếm 2 byte. */
        used += 2 * strlen(path) + 100;
        if (used > PAGE_BYTES) { /* Vượt ngưỡng 14 KB (< 16 KB frame) -> ngắt trang tại đây. */
            return RESULT_OK;
        }

        const char *kind_str = "FILE";
        if (item->kind == RESOURCE_DIR) {
            kind_str = "DIR";
        }
        cJSON *entry = cJSON_CreateObject();
        cJSON_AddNumberToObject(entry, "id", (double)item->id);
        cJSON_AddStringToObject(entry, "path", path);
        cJSON_AddStringToObject(entry, "kind", kind_str);
        cJSON_AddNumberToObject(entry, "size", (double)item->size);
        cJSON_AddItemToArray(entries, entry);
    }
    return RESULT_OK;
}

/**
 * @brief Xử lý `GET_MANIFEST {id, cursor?}`: chụp cây DFS và trả một trang kèm `total`.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` gốc cây và `cursor?` (0..`TREE_MAX`).
 * @param[out] data  Nhận `{entries:[{id, path, kind, size}], total, next_cursor}` (caller sở hữu).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_get_manifest(Client *c, const cJSON *args, cJSON **data) {
    /* Bước 1: Kiểm tra đăng nhập và đọc tham số id (thư mục gốc) cùng cursor phân trang. */
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t id = 0;
    int64_t cursor = 0;
    if (!json_id(args, "id", &id) || !optional_id(args, "cursor", 0, &cursor) ||
        cursor > TREE_MAX) {
        return BAD_REQUEST;
    }

    /* Bước 2: Cấp phát TreeSnapshot (~2.7 MB) trên heap và chụp toàn bộ cây thư mục theo DFS. */
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }

    Result r = tree_snapshot(id, tree);
    int index = (int)cursor;
    /* Bước 3: Điền 1 trang entries (<= 14 KB), gắn next_cursor (hoặc null) và tổng số mục total. */
    if (r == RESULT_OK) {
        *data = cJSON_CreateObject();
        r = fill_page(c, tree, &index, cJSON_AddArrayToObject(*data, "entries"));
        if (index < tree->count) {
            cJSON_AddNumberToObject(*data, "next_cursor", index);
        } else {
            cJSON_AddNullToObject(*data, "next_cursor");
        }
        cJSON_AddNumberToObject(*data, "total", tree->count);
    }
    /* Bước 4: Giải phóng snapshot trên heap và trả kết quả. */
    free(tree);
    return r;
}
