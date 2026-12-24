#include "manifest.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/json_args.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/tree.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATH_CAP 4096
#define PAGE_BYTES 14000 /* Nhỏ hơn CONTROL_MAX để cả trang vừa trong một frame. */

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
    if (stmt == NULL) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, parent_id);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    if (step == SQLITE_ROW) *id = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (step == SQLITE_ROW) return RESULT_OK;
    return (step == SQLITE_DONE) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Đi theo đường dẫn `"a/b/ten"` từ `*folder_id` và dừng ở thư mục cha của mục cuối.
 *
 * @param[in,out] path       Bản sao đường dẫn; hàm thay dấu `'/'` bằng `'\0'`.
 * @param[in,out] folder_id  Vào là ID thư mục gốc, ra là ID thư mục cha chứa mục cuối.
 * @param[out]    name       Nhận con trỏ trỏ tới phần tên mục cuối trong `path`.
 * @return RESULT_OK nếu hợp lệ; NOT_FOUND nếu thiếu thư mục trung gian; BAD_REQUEST nếu tên cuối sai; IO_ERROR.
 */
static Result walk_path(char *path, int64_t *folder_id, char **name) {
    char *slash;
    while ((slash = strchr(path, '/')) != NULL) {
        *slash = '\0';
        Result r = find_folder(*folder_id, path, folder_id);
        if (r != RESULT_OK) return r;
        path = slash + 1;
    }
    *name = path;
    return resource_valid_name(path) ? RESULT_OK : BAD_REQUEST;
}

/**
 * @brief Xử lý một mục manifest: `DIR` thì tạo thư mục mới, `FILE` thì trả ID thư mục cha để upload.
 *
 * @param[in]  c          Kết nối client đã đăng nhập.
 * @param[in]  root_id    ID thư mục đích gốc của lệnh `MANIFEST_PAGE`.
 * @param[in]  entry      Object JSON `{path, kind}`.
 * @param[out] folder_id  Nhận ID thư mục vừa tạo (với DIR) hoặc ID thư mục cha (với FILE).
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
static Result add_entry(Client *c, int64_t root_id, const cJSON *entry, int64_t *folder_id) {
    const cJSON *path = cJSON_GetObjectItemCaseSensitive(entry, "path");
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(entry, "kind");
    if (!cJSON_IsString(path) || !cJSON_IsString(kind) || strlen(path->valuestring) >= PATH_CAP)
        return BAD_REQUEST;
    char copy[PATH_CAP];
    char *name = NULL;
    strcpy(copy, path->valuestring);
    *folder_id = root_id;
    Result r = walk_path(copy, folder_id, &name);
    if (r != RESULT_OK) return r;
    r = acl_can(c->user_id, *folder_id, ACTION_CREATE);
    if (r != RESULT_OK) return r;
    if (strcmp(kind->valuestring, "FILE") == 0) return RESULT_OK;
    if (strcmp(kind->valuestring, "DIR") != 0) return BAD_REQUEST;

    int slot = (int)(c - clients);
    int64_t parent_id = *folder_id;
    r = resource_reserve_name(parent_id, name, slot);
    if (r != RESULT_OK) return r;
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
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
Result handle_manifest_page(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;
    int64_t root_id = 0;
    const cJSON *entries = cJSON_GetObjectItemCaseSensitive(args, "entries");
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "parent_id"), &root_id) ||
        !cJSON_IsArray(entries))
        return BAD_REQUEST;

    *data = cJSON_CreateObject();
    cJSON *ids = cJSON_AddArrayToObject(*data, "folder_ids");
    /* Cả trang trong một transaction: một mục lỗi thì không tạo thư mục nào của trang. */
    if (sqlite3_exec(db_handle(), "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return IO_ERROR;
    Result r = RESULT_OK;
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, entries) {
        int64_t folder_id = 0;
        r = add_entry(c, root_id, entry, &folder_id);
        if (r != RESULT_OK) break;
        cJSON_AddItemToArray(ids, cJSON_CreateNumber((double)folder_id));
    }
    if (r == RESULT_OK && sqlite3_exec(db_handle(), "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        r = IO_ERROR;
    if (r != RESULT_OK) sqlite3_exec(db_handle(), "ROLLBACK", NULL, NULL, NULL);
    return r;
}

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
    if (entry->parent_index >= 0) {
        if (!entry_path(tree, entry->parent_index, out)) return 0;
        if (strlen(out) + 1 >= PATH_CAP) return 0;
        strcat(out, "/");
    }
    if (strlen(out) + strlen(entry->resource.name) >= PATH_CAP) return 0;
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
        Result r = acl_can(c->user_id, item->id,
                           item->kind == RESOURCE_DIR ? ACTION_LIST : ACTION_READ);
        if (r != RESULT_OK) return r; /* Báo lỗi rõ, không âm thầm bỏ sót file. */
        if (!entry_path(tree, *index, path)) return TOO_LARGE;
        used += 2 * strlen(path) + 100; /* Ký tự " trong tên chiếm 2 byte khi ghi JSON. */
        if (used > PAGE_BYTES) return RESULT_OK;

        cJSON *entry = cJSON_CreateObject();
        cJSON_AddNumberToObject(entry, "id", (double)item->id);
        cJSON_AddStringToObject(entry, "path", path);
        cJSON_AddStringToObject(entry, "kind", item->kind == RESOURCE_DIR ? "DIR" : "FILE");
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
 * @param[out] data  Nhận `{entries:[{id, path, kind, size}], total, next_cursor}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_get_manifest(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;
    int64_t id = 0, cursor = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
        !optional_id(args, "cursor", 0, &cursor) || cursor > TREE_MAX)
        return BAD_REQUEST;
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) return IO_ERROR;

    Result r = tree_snapshot(id, tree);
    int index = (int)cursor;
    if (r == RESULT_OK) {
        *data = cJSON_CreateObject();
        r = fill_page(c, tree, &index, cJSON_AddArrayToObject(*data, "entries"));
        if (index < tree->count) cJSON_AddNumberToObject(*data, "next_cursor", index);
        else cJSON_AddNullToObject(*data, "next_cursor");
        cJSON_AddNumberToObject(*data, "total", tree->count);
    }
    free(tree);
    return r;
}
