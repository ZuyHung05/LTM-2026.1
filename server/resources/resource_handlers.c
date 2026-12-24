#include "resource_handlers.h"
#include "locks.h"
#include "resource.h"
#include "tree.h"
#include "../copy/copy.h"
#include "../permissions/acl.h"
#include "../protocol/json_args.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    cJSON *items;
    int64_t user_id;
} ListCtx;

/**
 * @brief Tính bitmask quyền hiệu lực (`PERM_R`/`PERM_W`/`PERM_X`) bằng `acl_can()`.
 *
 * @param[in]  user_id      ID người dùng cần kiểm tra quyền.
 * @param[in]  item         Metadata tài nguyên đích.
 * @param[out] permissions  Con trỏ nhận bitmask quyền (0..7), thuộc caller.
 * @return RESULT_OK nếu tính xong; trả lại mã lỗi khác FORBIDDEN nếu `acl_can()` lỗi.
 */
Result resource_permissions(int64_t user_id, const Resource *item, int *permissions) {
    *permissions = 0;
    Result r = acl_can(user_id, item->id, ACTION_READ);
    if (r == RESULT_OK) {
        *permissions |= PERM_R;
    } else if (r != FORBIDDEN) {
        return r;
    }
    if (item->kind == RESOURCE_DIR) {
        r = acl_can(user_id, item->id, ACTION_TRAVERSE);
        if (r == RESULT_OK) {
            *permissions |= PERM_X;
        } else if (r != FORBIDDEN) {
            return r;
        }
    }
    r = acl_can(user_id, item->id, ACTION_WRITE);
    if (r == RESULT_OK) {
        *permissions |= PERM_W;
    } else if (r != FORBIDDEN) {
        return r;
    }
    return RESULT_OK;
}

/**
 * @brief Callback của `resource_list()`: lọc quyền ACL và thêm từng mục vào mảng JSON.
 *
 * Mục không được quyền xem (`FORBIDDEN`) bị bỏ qua an toàn; lỗi hệ thống dừng duyệt.
 *
 * @param[in]     r       Metadata một mục con đọc từ SQLite.
 * @param[in,out] opaque  Con trỏ `ListCtx*` chứa `user_id` và mảng `items`.
 * @return 0 để tiếp tục duyệt; -1 nếu lỗi ACL hệ thống hoặc thiếu bộ nhớ JSON.
 */
static int list_visit(const Resource *r, void *opaque) {
    ListCtx *ctx = opaque;
    Action act = (r->kind == RESOURCE_DIR) ? ACTION_TRAVERSE : ACTION_READ;
    Result check = acl_can(ctx->user_id, r->id, act);
    if (check == FORBIDDEN) {
        return 0;
    }
    if (check != RESULT_OK) {
        return -1;
    }

    int permissions = 0;
    if (resource_permissions(ctx->user_id, r, &permissions) != RESULT_OK) {
        return -1;
    }

    cJSON *item = cJSON_CreateObject();
    if (item == NULL) {
        return -1;
    }

    const char *vis = "PRIVATE";
    if (r->visibility == PUBLIC) {
        vis = "PUBLIC";
    } else if (r->visibility == SHARED) {
        vis = "SHARED";
    }

    cJSON_AddNumberToObject(item, "id", (double)r->id);
    cJSON_AddNumberToObject(item, "parent_id", (double)r->parent_id);
    cJSON_AddNumberToObject(item, "owner_id", (double)r->owner_id);
    cJSON_AddStringToObject(item, "name", r->name);
    cJSON_AddStringToObject(item, "kind", (r->kind == RESOURCE_DIR) ? "DIR" : "FILE");
    cJSON_AddStringToObject(item, "visibility", vis);
    cJSON_AddNumberToObject(item, "size", (double)r->size);
    cJSON_AddNumberToObject(item, "permissions", permissions);
    cJSON_AddItemToArray(ctx->items, item);
    return 0;
}

/**
 * @brief Kiểm tra quyền sửa (MOVE + CREATE ở cha) trên toàn bộ cây con trước khi sửa thư mục.
 *
 * Cấp phát `TreeSnapshot` trên heap và tự giải phóng trước khi trả về.
 *
 * @param[in] user_id  ID người thực hiện thao tác.
 * @param[in] root_id  ID thư mục gốc của cây con cần kiểm tra.
 * @return RESULT_OK nếu mọi node trong cây đều được phép; FORBIDDEN, TOO_LARGE hoặc IO_ERROR nếu lỗi.
 */
static Result editable_tree(int64_t user_id, int64_t root_id) {
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }
    Result r = tree_snapshot(root_id, tree);
    for (int i = 0; r == RESULT_OK && i < tree->count; ++i) {
        Resource *node = &tree->entries[i].resource;
        r = acl_can(user_id, node->id, ACTION_MOVE);
        if (r == RESULT_OK) {
            r = acl_can(user_id, node->parent_id, ACTION_CREATE);
        }
    }
    free(tree);
    return r;
}

/**
 * @brief Kiểm tra cây tài nguyên có đang bị giữ khóa đọc/ghi hoặc đặt chỗ tên hay không.
 *
 * @param[in] id  ID gốc của cây cần kiểm tra.
 * @return RESULT_OK nếu hoàn toàn rảnh; BUSY nếu có lock/reservation; mã lỗi DB nếu truy vấn hỏng.
 */
static Result check_tree_free(int64_t id) {
    int busy = 0;
    Result r = lock_busy_tree_checked(id, &busy);
    if (r != RESULT_OK) {
        return r;
    }
    if (busy) {
        return BUSY;
    }
    r = reservation_busy_tree_checked(id, &busy);
    if (r != RESULT_OK) {
        return r;
    }
    return busy ? BUSY : RESULT_OK;
}

/**
 * @brief Đưa mọi phiên đang đứng trong cây vừa bị xóa về thư mục gốc `root_id` riêng.
 *
 * @param[in] tree  Snapshot cây các tài nguyên đã bị xóa khỏi SQLite.
 */
static void reset_clients_cwd(const TreeSnapshot *tree) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i].fd < 0) {
            continue;
        }
        for (int j = 0; j < tree->count; ++j) {
            if (clients[i].cwd_id == tree->entries[j].resource.id) {
                clients[i].cwd_id = clients[i].root_id;
                break;
            }
        }
    }
}

/**
 * @brief Xử lý lệnh CWD đổi thư mục làm việc hiện tại `c->cwd_id`.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập.
 * @param[in]     args  JSON chứa `id` thư mục cần chuyển tới.
 * @param[out]    data  Nhận `{cwd_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_cwd(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc và kiểm tra ID đích. */
    int64_t id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm tra tồn tại, là thư mục và có quyền duyệt (x). */
    Resource target;
    Result r = resource_get(id, &target);
    if (r != RESULT_OK) {
        return r;
    }
    if (target.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    r = acl_can(c->user_id, id, ACTION_TRAVERSE);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Cập nhật cwd của phiên và trả kết quả. */
    c->cwd_id = id;
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "cwd_id", (double)id);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh LIST liệt kê các mục con của `parent_id` (mặc định `c->cwd_id`).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `parent_id?`, `limit?` (1..50), `after_id?` (>= 0).
 * @param[out] data  Nhận `{items, next_after_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN hoặc IO_ERROR.
 */
Result handle_list(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc và kiểm tra tham số phân trang và thư mục cha. */
    int64_t id = 0;
    if (!optional_id(args, "parent_id", c->cwd_id, &id)) {
        return BAD_REQUEST;
    }

    int64_t after = 0;
    const cJSON *cur = cJSON_GetObjectItemCaseSensitive(args, "after_id");
    if (cur != NULL) {
        if (!cJSON_IsNumber(cur) || cur->valuedouble < 0) {
            return BAD_REQUEST;
        }
        after = (int64_t)cur->valuedouble;
    }

    int limit = 50;
    const cJSON *lim = cJSON_GetObjectItemCaseSensitive(args, "limit");
    if (lim != NULL) {
        if (!cJSON_IsNumber(lim) || lim->valueint < 1 || lim->valueint > 50) {
            return BAD_REQUEST;
        }
        limit = lim->valueint;
    }

    /* 2. Kiểm tra thư mục cha tồn tại và user có quyền liệt kê (r+x). */
    Resource parent;
    Result r = resource_get(id, &parent);
    if (r != RESULT_OK) {
        return r;
    }
    if (parent.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    r = acl_can(c->user_id, id, ACTION_LIST);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Truy vấn từng trang mục con và lọc qua callback `list_visit`. */
    *data = cJSON_CreateObject();
    cJSON *items = cJSON_AddArrayToObject(*data, "items");
    ListCtx ctx = {items, c->user_id};
    int64_t next = 0;
    r = resource_list(id, after, limit, list_visit, &ctx, &next);
    if (r != RESULT_OK) {
        return r;
    }

    if (next > 0) {
        cJSON_AddNumberToObject(*data, "next_after_id", (double)next);
    } else {
        cJSON_AddNullToObject(*data, "next_after_id");
    }
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh MKDIR tạo thư mục mới dưới `parent_id` (mặc định `c->cwd_id`).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `parent_id?` và `name`.
 * @param[out] data  Nhận `{id}` thư mục vừa tạo (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, CONFLICT, BUSY hoặc IO_ERROR.
 */
Result handle_mkdir(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc và kiểm tra tham số đầu vào. */
    int64_t parent_id = 0;
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id)) {
        return BAD_REQUEST;
    }
    if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm tra quyền tạo (w+x) và đặt chỗ tên để chống trùng đồng thời. */
    int slot = (int)(c - clients);
    Result r = acl_can(c->user_id, parent_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }
    r = resource_reserve_name(parent_id, name->valuestring, slot);
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Tạo dòng thư mục trong SQLite rồi nhả đặt chỗ. */
    int64_t created = 0;
    r = resource_mkdir(c->user_id, parent_id, name->valuestring, &created);
    reservation_release(parent_id, name->valuestring, slot);
    if (r != RESULT_OK) {
        return r;
    }

    /* 4. Trả ID thư mục mới. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)created);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh RENAME đổi tên file hoặc thư mục trong SQLite.
 *
 * Cấm đổi tên root, chặn khi đang bị khóa/đặt chỗ và kiểm quyền toàn cây với thư mục.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` và `name` mới.
 * @param[out] data  Nhận `{id, name}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_rename(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc và kiểm tra tham số. */
    int64_t id = 0;
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
        return BAD_REQUEST;
    }
    if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm tra tồn tại, cấm root, quyền sở hữu + quyền cha và trạng thái khóa. */
    Resource target;
    Result r = resource_get(id, &target);
    if (r != RESULT_OK) {
        return r;
    }
    if (target.parent_id == 0) {
        return FORBIDDEN;
    }
    if ((r = acl_can(c->user_id, id, ACTION_RENAME)) != RESULT_OK ||
        (r = acl_can(c->user_id, target.parent_id, ACTION_CREATE)) != RESULT_OK) {
        return r;
    }
    if (target.kind == RESOURCE_DIR && (r = editable_tree(c->user_id, id)) != RESULT_OK) {
        return r;
    }
    if ((r = check_tree_free(id)) != RESULT_OK) {
        return r;
    }

    /* 3. Đặt chỗ tên mới (nếu khác tên cũ) rồi cập nhật SQLite. */
    if (strcmp(target.name, name->valuestring) != 0) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(target.parent_id, name->valuestring, slot);
        if (r != RESULT_OK) {
            return r;
        }
        r = resource_rename(id, name->valuestring);
        reservation_release(target.parent_id, name->valuestring, slot);
        if (r != RESULT_OK) {
            return r;
        }
    }

    /* 4. Trả kết quả sau đổi tên. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    cJSON_AddStringToObject(*data, "name", name->valuestring);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh DELETE xóa file hoặc xóa đệ quy cả cây thư mục.
 *
 * Kiểm quyền và trạng thái bận trên toàn bộ cây trước khi xóa metadata trong 1 transaction,
 * sau đó xóa blob vật lý và đưa `cwd_id` của các kết nối đang ở trong cây về `root_id`.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` tài nguyên cần xóa.
 * @param[out] data  Nhận `{id}` khi thành công (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_delete(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Kiểm tra tham số, cấm xóa root, kiểm quyền nút gốc và trạng thái khóa. */
    int64_t id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
        return BAD_REQUEST;
    }
    Resource src;
    Result r = resource_get(id, &src);
    if (r != RESULT_OK) {
        return r;
    }
    if (src.parent_id == 0) {
        return FORBIDDEN;
    }
    if ((r = acl_can(c->user_id, id, ACTION_DELETE)) != RESULT_OK ||
        (r = acl_can(c->user_id, src.parent_id, ACTION_CREATE)) != RESULT_OK ||
        (r = check_tree_free(id)) != RESULT_OK) {
        return r;
    }

    /* 2. Chụp snapshot cây và kiểm tra quyền DELETE trên từng mục con. */
    TreeSnapshot *tree = malloc(sizeof(*tree));
    if (tree == NULL) {
        return IO_ERROR;
    }
    r = tree_snapshot(id, tree);
    for (int j = 0; r == RESULT_OK && j < tree->count; ++j) {
        Resource *node = &tree->entries[j].resource;
        r = acl_can(c->user_id, node->id, ACTION_DELETE);
        if (r == RESULT_OK) {
            r = acl_can(c->user_id, node->parent_id, ACTION_CREATE);
        }
    }
    if (r != RESULT_OK) {
        free(tree);
        return r;
    }

    /* 3. Xóa metadata trong transaction, xóa blob và cập nhật cwd của các phiên khác. */
    r = resource_delete_tree(tree);
    if (r == RESULT_OK || (r == IO_ERROR && resource_get(id, &src) == NOT_FOUND)) {
        reset_clients_cwd(tree);
    }
    free(tree);
    if (r != RESULT_OK) {
        return r;
    }

    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh MOVE di chuyển file/thư mục sang thư mục cha mới.
 *
 * Cấm di chuyển root, chặn chu trình (di chuyển vào chính mình hoặc con cháu) và chặn khi bận.
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` nguồn và `dest_parent_id`.
 * @param[out] data  Nhận `{id, parent_id}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT, TOO_LARGE hoặc IO_ERROR.
 */
Result handle_move(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số và kiểm tra nguồn/đích hợp lệ. */
    int64_t id = 0;
    int64_t dest_id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
        !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
        return BAD_REQUEST;
    }

    Resource src;
    Resource dst;
    Result r = resource_get(id, &src);
    if (r != RESULT_OK) {
        return r;
    }
    if (src.parent_id == 0) {
        return FORBIDDEN;
    }
    r = resource_get(dest_id, &dst);
    if (r != RESULT_OK) {
        return r;
    }
    if (dst.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm tra quyền nguồn/đích, quyền toàn cây, khóa bận và chống chu trình. */
    if ((r = acl_can(c->user_id, id, ACTION_MOVE)) != RESULT_OK ||
        (r = acl_can(c->user_id, src.parent_id, ACTION_CREATE)) != RESULT_OK ||
        (r = acl_can(c->user_id, dest_id, ACTION_CREATE)) != RESULT_OK) {
        return r;
    }
    if (src.kind == RESOURCE_DIR && (r = editable_tree(c->user_id, id)) != RESULT_OK) {
        return r;
    }
    if ((r = check_tree_free(id)) != RESULT_OK) {
        return r;
    }

    int cycle = 0;
    if ((r = resource_is_descendant(dest_id, id, &cycle)) != RESULT_OK) {
        return r;
    }
    if (cycle) {
        return BAD_REQUEST;
    }

    /* 3. Đặt chỗ tên tại đích (nếu đổi cha) và cập nhật `parent_id` trong SQLite. */
    if (dest_id != src.parent_id) {
        int slot = (int)(c - clients);
        r = resource_reserve_name(dest_id, src.name, slot);
        if (r != RESULT_OK) {
            return r;
        }
        r = resource_move(id, dest_id);
        reservation_release(dest_id, src.name, slot);
        if (r != RESULT_OK) {
            return r;
        }
    }

    /* 4. Trả kết quả sau di chuyển. */
    *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(*data, "id", (double)id);
    cJSON_AddNumberToObject(*data, "parent_id", (double)dest_id);
    return RESULT_OK;
}

/**
 * @brief Xử lý lệnh COPY khởi tạo `CopyJob` chạy từng khúc 64 KiB trong vòng `select()`.
 *
 * Nếu thành công, `c->copy_job` được cấp phát và thuộc quyền quản lý của event loop;
 * RESPONSE cuối cùng sẽ do `command_copy_finished()` gửi khi job kết thúc.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập.
 * @param[in]     args  JSON chứa `id` nguồn và `dest_parent_id`.
 * @param[out]    data  Không sử dụng.
 * @return RESULT_OK khi job đã khởi tạo; hoặc mã lỗi tương ứng nếu kiểm tra thất bại.
 */
Result handle_copy(Client *c, const cJSON *args, cJSON **data) {
    (void)data;
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    int64_t id = 0;
    int64_t dest_id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
        !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
        return BAD_REQUEST;
    }
    return copy_start(c, id, dest_id);
}
