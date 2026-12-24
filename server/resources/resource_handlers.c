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
 * @brief Đổi enum `Visibility` sang chuỗi tên chuẩn ("PRIVATE", "SHARED", "PUBLIC").
 *
 * @param[in] v  Giá trị chế độ hiển thị của tài nguyên.
 * @return Chuỗi hằng tĩnh tương ứng (không cần giải phóng).
 */
const char *visibility_name(Visibility v) {
    if (v == PUBLIC) return "PUBLIC";
    if (v == SHARED) return "SHARED";
    return "PRIVATE";
}

/**
 * @brief Chuyển metadata `Resource` cùng quyền hiệu lực sang object JSON chuẩn cho LIST/SEARCH.
 *
 * @param[in] item         Metadata tài nguyên cần xuất JSON.
 * @param[in] permissions  Bitmask quyền hiệu lực (0..7) của người dùng hiện tại.
 * @return Con trỏ `cJSON*` mới cấp phát (caller chịu trách nhiệm gắn vào cha hoặc `cJSON_Delete`),
 *         hoặc NULL nếu thiếu bộ nhớ.
 */
cJSON *resource_json(const Resource *item, int permissions) {
    cJSON *obj = cJSON_CreateObject();
    if (obj == NULL) return NULL;
    cJSON_AddNumberToObject(obj, "id", (double)item->id);
    cJSON_AddNumberToObject(obj, "parent_id", (double)item->parent_id);
    cJSON_AddNumberToObject(obj, "owner_id", (double)item->owner_id);
    cJSON_AddStringToObject(obj, "name", item->name);
    cJSON_AddStringToObject(obj, "kind", (item->kind == RESOURCE_DIR) ? "DIR" : "FILE");
    cJSON_AddStringToObject(obj, "visibility", visibility_name(item->visibility));
    cJSON_AddNumberToObject(obj, "size", (double)item->size);
    cJSON_AddNumberToObject(obj, "permissions", permissions);
    return obj;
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

    cJSON *item = resource_json(r, permissions);
    if (item == NULL) return -1;
    cJSON_AddItemToArray(ctx->items, item);
    return 0;
}

/**
 * @brief Kiểm tra cây tài nguyên có đang bị giữ khóa đọc/ghi hoặc đặt chỗ tên hay không.
 *
 * @param[in] id  ID gốc của cây cần kiểm tra.
 * @return RESULT_OK nếu hoàn toàn rảnh; BUSY nếu có lock/reservation; mã lỗi DB nếu truy vấn hỏng.
 */
static Result check_tree_free(int64_t id) {
    int busy = 0;
    Result r = lock_busy_tree(id, &busy);
    if (r != RESULT_OK) {
        return r;
    }
    if (busy) {
        return BUSY;
    }
    r = reservation_busy_tree(id, &busy);
    if (r != RESULT_OK) {
        return r;
    }
    return busy ? BUSY : RESULT_OK;
}

/**
 * @brief Kiểm tra các điều kiện chung trước khi sửa/xóa/di chuyển một tài nguyên.
 *
 * Gồm: tồn tại trong DB, không phải thư mục root, có quyền `action` trên đích, có `ACTION_CREATE`
 * (`w+x`) trên thư mục cha, và cây không đang bị giữ khóa/đặt chỗ.
 *
 * @param[in]  c       Kết nối client đã đăng nhập.
 * @param[in]  id      ID tài nguyên cần thao tác.
 * @param[in]  action  Hành động kiểm tra (`ACTION_RENAME`, `ACTION_DELETE`, `ACTION_MOVE`).
 * @param[out] out     Struct nhận metadata tài nguyên đã đọc (thuộc caller).
 * @return RESULT_OK nếu đủ điều kiện; NOT_FOUND, FORBIDDEN, BUSY hoặc IO_ERROR.
 */
static Result check_can_modify(Client *c, int64_t id, Action action, Resource *out) {
    Result r = resource_get(id, out);
    if (r != RESULT_OK) return r;
    if (out->parent_id == 0) return FORBIDDEN; /* Không ai được sửa thư mục root. */
    r = acl_can(c->user_id, id, action);
    if (r != RESULT_OK) return r;
    r = acl_can(c->user_id, out->parent_id, ACTION_CREATE);
    if (r != RESULT_OK) return r;
    return check_tree_free(id);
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
 * @param[in]  args  JSON chứa `parent_id?`, `limit?` (mặc định và tối đa 20), `after_id?` (>= 0).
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

    int limit;
    int64_t after;
    if (!page_args(args, 20, 20, &limit, &after)) return BAD_REQUEST;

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

    add_next_cursor(*data, next);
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
 * Cấm đổi tên root, yêu cầu quyền sở hữu + `w+x` ở cha và chặn khi cây đang bị khóa/đặt chỗ
 * (không chụp hay kiểm quyền toàn cây con).
 *
 * @param[in]  c     Kết nối client đã đăng nhập.
 * @param[in]  args  JSON chứa `id` và `name` mới.
 * @param[out] data  Nhận `{id, name}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY, CONFLICT hoặc IO_ERROR.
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
    Result r = check_can_modify(c, id, ACTION_RENAME, &target);
    if (r != RESULT_OK) return r;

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
 * sau đó xóa blob vật lý (lỗi `unlink` sau COMMIT chỉ ghi cảnh báo stderr, vẫn trả `RESULT_OK`)
 * và đưa `cwd_id` của các kết nối đang ở trong cây về `root_id`.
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
    Result r = check_can_modify(c, id, ACTION_DELETE, &src);
    if (r != RESULT_OK) return r;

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
    if (r == RESULT_OK) {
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
    Result r = check_can_modify(c, id, ACTION_MOVE, &src);
    if (r != RESULT_OK) return r;
    r = acl_can(c->user_id, dest_id, ACTION_CREATE);
    if (r != RESULT_OK) return r;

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
