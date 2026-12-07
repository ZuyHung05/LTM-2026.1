#include "command.h"
#include "../auth/auth.h"
#include "../copy/copy.h"
#include "../net/stream.h"
#include "../permissions/acl.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../utils/audit.h"
#include <cjson/cJSON.h>
#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Đổi mã kết quả nội bộ (enum Result) thành chuỗi mã lỗi chuẩn gửi trong JSON RESPONSE.
 *
 * [Caller]:
 * - respond() gọi để điền trường `"code"` (và `"message"` khi lỗi) trong JSON trả về client.
 * - command_dispatch() / command_copy_finished() gọi để ghi cột `result` vào bảng `audit_logs`.
 *
 * @param[in] r Mã kết quả từ các hàm auth/resource/dispatcher.
 * @return Con trỏ tới chuỗi hằng (ví dụ "OK", "CONFLICT"), caller KHÔNG được free.
 */
static const char *code_name(Result r) {
    switch (r) {
    case RESULT_OK:
        return "OK";
    case BAD_REQUEST:
        return "BAD_REQUEST";
    case UNAUTHENTICATED:
        return "UNAUTHENTICATED";
    case FORBIDDEN:
        return "FORBIDDEN";
    case NOT_FOUND:
        return "NOT_FOUND";
    case CONFLICT:
        return "CONFLICT";
    case BUSY:
        return "BUSY";
    case INVALID_STATE:
        return "INVALID_STATE";
    case TOO_LARGE:
        return "TOO_LARGE";
    case IO_ERROR:
        return "IO_ERROR";
    case INTEGRITY_ERROR:
        return "INTEGRITY_ERROR";
    default:
        return "INTERNAL_ERROR";
    }
}

/**
 * @brief Chuyển struct Profile (C) sang đối tượng cJSON chỉ gồm 4 trường công khai.
 *        Tuyệt đối không đưa password, salt hay hash vào JSON trả về client.
 *
 * [Caller]: dispatch_auth() gọi sau khi auth_register(), auth_login(), auth_profile(),
 *           hoặc auth_update_profile() thành công; gắn object trả về vào `*data` để
 *           respond() đóng gói vào trường `"data"` của RESPONSE rồi tự xóa.
 *
 * @param[in] p Struct Profile đã được tầng auth điền đầy đủ.
 * @return Con trỏ cJSON mới cấp phát (thuộc caller), hoặc NULL nếu thiếu bộ nhớ.
 */
static cJSON *profile_json(const Profile *p) {
    cJSON *data = cJSON_CreateObject();
    if (data == NULL) {
        return NULL;
    }
    if (cJSON_AddNumberToObject(data, "id", (double)p->id) == NULL ||
        cJSON_AddNumberToObject(data, "root_id", (double)p->root_id) == NULL ||
        cJSON_AddStringToObject(data, "username", p->username) == NULL ||
        cJSON_AddStringToObject(data, "display_name", p->display_name) == NULL) {
        cJSON_Delete(data);
        return NULL;
    }
    return data;
}

typedef enum {
    FIELD_USERNAME,
    FIELD_PASSWORD,
    FIELD_DISPLAY_NAME,
} AuthField;

/**
 * @brief Kiểm tra kiểu chuỗi, độ dài và ký tự hợp lệ của tham số JSON trước khi gọi tầng auth/SQLite.
 *
 * [Caller]: dispatch_auth() gọi trong các lệnh REGISTER, LOGIN (username + password)
 *           và UPDATE_PROFILE (display_name). Nếu hàm trả 0, caller trả ngay BAD_REQUEST.
 *
 * @param[in] item  Nút JSON lấy từ `args` (có thể là NULL nếu client gửi thiếu trường).
 * @param[in] field Loại trường cần kiểm tra: FIELD_USERNAME, FIELD_PASSWORD hoặc FIELD_DISPLAY_NAME.
 * @return 1 nếu hợp lệ, 0 nếu thiếu/sai kiểu/sai độ dài/chứa ký tự cấm.
 */
static int valid_string(const cJSON *item, AuthField field) {
    /* Nếu thiếu trường đó (item == NULL) hoặc không phải chuỗi JSON (ví dụ gửi số 123) -> loại ngay. */
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return 0;
    }
    const char *text = item->valuestring;
    size_t len = strlen(text);

    switch (field) {
    case FIELD_USERNAME:
        /* Username: dài 3..32 ký tự, chỉ gồm chữ ASCII, chữ số và gạch dưới '_' (không khoảng trắng). */
        if (len < 3 || len > 32) {
            return 0;
        }
        return strspn(text,
                      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == len;
    case FIELD_PASSWORD:
        /* Password: dài 8..128 byte, cho phép mọi ký tự. */
        return len >= 8 && len <= 128;
    case FIELD_DISPLAY_NAME:
        /* Display name: dài 0..100 byte (cho phép chuỗi rỗng và tiếng Việt UTF-8). */
        return len <= 100;
    }
    return 0;
}

/**
 * @brief Đọc một số nguyên dương (>= 1) từ nút JSON (dùng cho `id`, `parent_id`, `dest_parent_id`).
 *
 * [Caller]:
 * - optional_id() và dispatch_resource() gọi để đọc ID tài nguyên từ `args`.
 * - command_dispatch() gọi để lấy `resource_id` ghi vào bảng `audit_logs`.
 *
 * @param[in]  item Nút JSON cần đọc.
 * @param[out] out  Con trỏ nhận giá trị int64_t nếu hợp lệ.
 * @return 1 nếu là số nguyên dương hợp lệ, 0 nếu thiếu hoặc sai kiểu (ví dụ số thực 1.5, số âm).
 */
static int json_id(const cJSON *item, int64_t *out) {
    if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble) || item->valuedouble < 1 ||
        floor(item->valuedouble) != item->valuedouble) {
        return 0;
    }
    *out = (int64_t)item->valuedouble;
    return 1;
}

/**
 * @brief Đọc tham số ID tùy chọn trong `args`; nếu client không gửi trường `key` thì dùng `fallback`.
 *
 * [Caller]: dispatch_resource() gọi cho lệnh LIST và MKDIR: nếu client bỏ trống `"parent_id"`,
 *           tự động lấy `c->cwd_id` (thư mục hiện tại của phiên).
 *
 * @return 1 nếu hợp lệ (hoặc dùng fallback), 0 nếu client có gửi nhưng giá trị không phải số nguyên dương.
 */
static int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, key);
    if (item == NULL) {
        *out = fallback;
        return 1;
    }
    return json_id(item, out);
}

/* Ngữ cảnh dùng chung giữa dispatch_resource(LIST) và hàm callback list_visit(). */
typedef struct {
    cJSON *items; /* Mảng JSON `items` đang gom các file/thư mục con. */
    int64_t user; /* ID user đang gọi LIST (để lọc quyền từng mục bằng acl_can). */
    size_t bytes; /* Ước lượng tổng kích thước JSON hiện tại để không vượt CONTROL_MAX (16 KiB). */
    int full;     /* = 1 nếu trang bị cắt sớm vì sắp đầy 16 KiB. */
} ListContext;

/**
 * @brief Hàm callback được resource_list() gọi cho từng mục con đọc được từ SQLite.
 *        Nhiệm vụ: lọc quyền ACL -> tạo JSON cho mục đó -> kiểm tra kích thước 16 KiB -> nối vào `items`.
 *
 * [Caller]: resource_list() trong server/resources/resource.c gọi bên trong vòng lặp `while (SQLITE_ROW)`.
 *
 * @param[in]     r      Bản ghi Resource của 1 file/thư mục con.
 * @param[in,out] opaque Con trỏ ListContext do dispatch_resource() truyền sang.
 * @return 0 để tiếp tục duyệt mục tiếp theo,
 *         1 nếu sắp vượt giới hạn 16 KiB (báo resource_list dừng trang này ngay trước mục `r`),
 *        -1 nếu hết bộ nhớ.
 */
static int list_visit(const Resource *r, void *opaque) {
    ListContext *ctx = opaque;

    /* Bước 1: Kiểm tra quyền trên từng mục con (thư mục cần quyền duyệt X, file cần quyền đọc R).
     * Mục nào user không có quyền thì âm thầm bỏ qua (trả 0 để duyệt tiếp mục sau). */
    Action action = (r->kind == RESOURCE_DIR) ? ACTION_TRAVERSE : ACTION_READ;
    if (acl_can(ctx->user, r->id, action) != RESULT_OK) {
        return 0;
    }

    /* Bước 2: Đóng gói thông tin mục con thành 1 object JSON. */
    cJSON *item = cJSON_CreateObject();
    if (item == NULL) {
        return -1;
    }
    const char *vis = (r->visibility == PUBLIC)   ? "PUBLIC"
                      : (r->visibility == SHARED) ? "SHARED"
                                                  : "PRIVATE";
    int ok = cJSON_AddNumberToObject(item, "id", (double)r->id) &&
             cJSON_AddNumberToObject(item, "parent_id", (double)r->parent_id) &&
             cJSON_AddNumberToObject(item, "owner_id", (double)r->owner_id) &&
             cJSON_AddStringToObject(item, "name", r->name) &&
             cJSON_AddStringToObject(item, "kind", (r->kind == RESOURCE_DIR) ? "DIR" : "FILE") &&
             cJSON_AddStringToObject(item, "visibility", vis) &&
             cJSON_AddNumberToObject(item, "size", (double)r->size);
    if (!ok) {
        cJSON_Delete(item);
        return -1;
    }

    /* Bước 3: Đo thử kích thước chuỗi JSON của mục này. Nếu cộng vào sẽ vượt ngưỡng 16 KiB (CONTROL_MAX)
     * thì không thêm vào trang hiện tại mà trả 1 để resource_list() dừng sớm, để dành sang trang sau. */
    char *serialized = cJSON_PrintUnformatted(item);
    if (serialized == NULL) {
        cJSON_Delete(item);
        return -1;
    }
    size_t item_len = strlen(serialized);
    free(serialized);

    if (ctx->bytes + item_len + 256 > CONTROL_MAX) {
        ctx->full = 1;
        cJSON_Delete(item);
        return 1;
    }

    /* Bước 4: Còn đủ chỗ -> cộng dồn kích thước và gắn `item` vào mảng `ctx->items`. */
    ctx->bytes += item_len + 1;
    cJSON_AddItemToArray(ctx->items, item);
    return 0;
}

/**
 * @brief Xử lý nhóm lệnh thao tác file và thư mục:
 *        - Ngày 3: CWD, LIST, MKDIR, RENAME.
 *        - Ngày 4: DELETE, MOVE, COPY.
 *
 * [Caller]: command_dispatch() gọi khi is_resource_cmd(cmd) == 1.
 *           Sau khi trả Result (và `*data` nếu OK), command_dispatch() sẽ ghi audit và gọi respond().
 *
 * @param[in,out] c    Phiên client đang gọi lệnh (bắt buộc đã đăng nhập; CWD sẽ cập nhật c->cwd_id).
 * @param[in]     cmd  Tên lệnh ("CWD", "LIST", "MKDIR", "RENAME", ...).
 * @param[in]     args Object tham số JSON.
 * @param[out]    data Nhận object JSON kết quả khi trả RESULT_OK.
 */
static Result dispatch_resource(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    /* Mọi lệnh thao tác file/thư mục đều bắt buộc client phải đăng nhập trước. */
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    int64_t id = 0;
    Result r = BAD_REQUEST;

    /* ==================== 1. CWD (Đổi thư mục hiện tại của phiên) ==================== */
    if (strcmp(cmd, "CWD") == 0) {
        /* Bước 1: Đọc ID thư mục đích cần chuyển tới. */
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        /* Bước 2: Kiểm tra ID tồn tại và đúng là thư mục (không thể CWD vào một FILE). */
        Resource target;
        r = resource_get(id, &target);
        if (r != RESULT_OK) {
            return r;
        }
        if (target.kind != RESOURCE_DIR) {
            return BAD_REQUEST;
        }
        /* Bước 3: Kiểm tra user có quyền duyệt (ACTION_TRAVERSE = bit X) vào thư mục này không. */
        r = acl_can(c->user_id, id, ACTION_TRAVERSE);
        if (r != RESULT_OK) {
            return r;
        }
        /* Bước 4: Đóng gói kết quả `{"cwd_id": id}` và cập nhật thư mục hiện tại trên phiên `c`. */
        *data = cJSON_CreateObject();
        if (*data == NULL || !cJSON_AddNumberToObject(*data, "cwd_id", (double)id)) {
            return INTERNAL_ERROR;
        }
        c->cwd_id = id;
        return RESULT_OK;
    }

    /* ==================== 2. LIST (Liệt kê con trong thư mục, có phân trang) ==================== */
    if (strcmp(cmd, "LIST") == 0) {
        /* Bước 1: Lấy `parent_id` (nếu bỏ trống thì mặc định liệt kê thư mục hiện tại `c->cwd_id`). */
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) {
            return BAD_REQUEST;
        }

        /* Đọc tham số phân trang tùy chọn `after_id` (mặc định 0) và `limit` (mặc định 50, tối đa 100). */
        int64_t after = 0;
        const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(args, "after_id");
        if (cursor != NULL) {
            if (!cJSON_IsNumber(cursor) || cursor->valuedouble < 0 ||
                floor(cursor->valuedouble) != cursor->valuedouble) {
                return BAD_REQUEST;
            }
            after = (int64_t)cursor->valuedouble;
        }

        int limit = 50;
        const cJSON *limit_item = cJSON_GetObjectItemCaseSensitive(args, "limit");
        if (limit_item != NULL) {
            if (!cJSON_IsNumber(limit_item) || limit_item->valuedouble < 1 ||
                limit_item->valuedouble > 100 ||
                floor(limit_item->valuedouble) != limit_item->valuedouble) {
                return BAD_REQUEST;
            }
            limit = limit_item->valueint;
        }

        /* Bước 2: Kiểm tra thư mục cha tồn tại, là DIR, và user có quyền ACTION_LIST (R + X). */
        Resource parent;
        r = resource_get(id, &parent);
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

        /* Bước 3: Tạo mảng JSON `items` và gọi resource_list() để duyệt DB qua callback `list_visit`. */
        *data = cJSON_CreateObject();
        if (*data == NULL) {
            return INTERNAL_ERROR;
        }
        cJSON *items = cJSON_AddArrayToObject(*data, "items");
        if (items == NULL) {
            return INTERNAL_ERROR;
        }

        ListContext context = {items, c->user_id, 128, 0};
        int64_t next = 0;
        r = resource_list(id, after, limit, list_visit, &context, &next);
        if (r != RESULT_OK) {
            return r;
        }
        if (context.full && next == 0) {
            next = after;
        }

        /* Bước 4: Gắn `next_after_id` (số ID để client gọi trang sau, hoặc `null` nếu đã hết). */
        if (next > 0) {
            if (!cJSON_AddNumberToObject(*data, "next_after_id", (double)next)) {
                return INTERNAL_ERROR;
            }
        } else if (!cJSON_AddNullToObject(*data, "next_after_id")) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }

    /* ==================== 3. MKDIR (Tạo thư mục mới) ==================== */
    if (strcmp(cmd, "MKDIR") == 0) {
        /* Bước 1: Lấy `parent_id` (mặc định `c->cwd_id`) và kiểm tra tên thư mục hợp lệ. */
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) {
            return BAD_REQUEST;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
            return BAD_REQUEST;
        }

        /* Bước 2: Kiểm tra user có quyền tạo mới (`ACTION_CREATE` = W + X) trong thư mục cha. */
        r = acl_can(c->user_id, id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 3: Đặt chỗ tên trong RAM (tránh đụng với client khác đang upload cùng tên)
         * -> gọi resource_mkdir() tạo dòng mới trong SQLite -> nhả đặt chỗ ngay sau khi xong. */
        int client = (int)(c - clients);
        r = resource_reserve_name(id, name->valuestring, client);
        if (r != RESULT_OK) {
            return r;
        }
        int64_t created = 0;
        r = resource_mkdir(c->user_id, id, name->valuestring, &created);
        reservation_release(id, name->valuestring, client);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 4: Trả về ID của thư mục vừa tạo `{"id": created}`. */
        *data = cJSON_CreateObject();
        if (*data == NULL || !cJSON_AddNumberToObject(*data, "id", (double)created)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }

    /* ==================== 4. RENAME (Đổi tên file hoặc thư mục) ==================== */
    if (strcmp(cmd, "RENAME") == 0) {
        /* Bước 1: Đọc `id` tài nguyên cần đổi tên và kiểm tra tên mới `name` hợp lệ. */
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
            return BAD_REQUEST;
        }

        /* Bước 2: Đọc thông tin tài nguyên; cấm đổi tên thư mục gốc root (`parent_id == 0`). */
        Resource target;
        r = resource_get(id, &target);
        if (r != RESULT_OK) {
            return r;
        }
        if (target.parent_id == 0) {
            return FORBIDDEN;
        }

        /* Bước 3: Kiểm tra quyền: phải là owner (`ACTION_RENAME`) và có quyền sửa trong cha (`ACTION_CREATE`). */
        r = acl_can(c->user_id, id, ACTION_RENAME);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, target.parent_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 4: Kiểm tra cây này không có ai đang đọc/copy/upload dở -> nếu bận trả BUSY. */
        if (lock_busy_tree(id) || reservation_busy_tree(id)) {
            return BUSY;
        }

        /* Bước 5: Nếu tên mới khác tên cũ thì reserve tên mới -> UPDATE SQLite -> nhả reserve. */
        if (strcmp(target.name, name->valuestring) != 0) {
            int client = (int)(c - clients);
            r = resource_reserve_name(target.parent_id, name->valuestring, client);
            if (r != RESULT_OK) {
                return r;
            }
            r = resource_rename(id, name->valuestring);
            reservation_release(target.parent_id, name->valuestring, client);
            if (r != RESULT_OK) {
                return r;
            }
        }

        /* Bước 6: Trả kết quả `{"id": id, "name": "..."}`. */
        *data = cJSON_CreateObject();
        if (*data == NULL || !cJSON_AddNumberToObject(*data, "id", (double)id) ||
            !cJSON_AddStringToObject(*data, "name", name->valuestring)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }
    /* ==================== 5. COPY (Sao chép file bất đồng bộ từng 64 KiB) ==================== */
    if (strcmp(cmd, "COPY") == 0) {
        /* Bước 1: Đọc ID file nguồn và ID thư mục đích `dest_parent_id`. */
        int64_t dest_id = 0;
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
            !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
            return BAD_REQUEST;
        }
        /* Bước 2: Gọi copy_start() kiểm quyền, lấy lock, mở file và tạo CopyJob trên socket `c`.
         * Việc copy dữ liệu từng khúc 64 KiB sẽ chạy trong run_server_loop() -> copy_step(). */
        return copy_start(c, id, dest_id);
    }

    /* ==================== 6. DELETE (Xóa file hoặc thư mục rỗng) ==================== */
    if (strcmp(cmd, "DELETE") == 0) {
        /* Bước 1: Đọc ID tài nguyên cần xóa và kiểm tra tồn tại; cấm xóa root. */
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        Resource source;
        r = resource_get(id, &source);
        if (r != RESULT_OK) {
            return r;
        }
        if (source.parent_id == 0) {
            return FORBIDDEN;
        }

        /* Bước 2: Kiểm tra quyền: phải là owner (`ACTION_DELETE`) và có quyền sửa trong cha (`ACTION_CREATE`). */
        r = acl_can(c->user_id, id, ACTION_DELETE);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, source.parent_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 3: Kiểm tra cây này có đang bị ai đọc/copy/upload dở không -> bận thì trả BUSY. */
        int busy = 0;
        r = lock_busy_tree_checked(id, &busy);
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
        if (busy) {
            return BUSY;
        }

        /* Bước 4: Gọi resource_delete() xóa trong SQLite (và xóa blob qua storage/trash/). */
        int cleanup_pending = 0;
        r = resource_delete(id, &cleanup_pending);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 5: Nếu vừa xóa một thư mục, đưa mọi phiên đang đứng trong thư mục đó về lại `root_id`. */
        if (source.kind == RESOURCE_DIR) {
            for (int i = 0; i < MAX_CLIENTS; ++i) {
                if (clients[i].fd >= 0 && clients[i].cwd_id == id) {
                    clients[i].cwd_id = clients[i].root_id;
                }
            }
        }

        /* Bước 6: Trả kết quả `{"id": id, "cleanup_pending": true/false}`. */
        *data = cJSON_CreateObject();
        if (*data == NULL || !cJSON_AddNumberToObject(*data, "id", (double)id) ||
            !cJSON_AddBoolToObject(*data, "cleanup_pending", cleanup_pending)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }

    /* ==================== 7. MOVE (Di chuyển file/thư mục sang cha mới) ==================== */
    if (strcmp(cmd, "MOVE") == 0) {
        /* Bước 1: Đọc `id` nguồn và `dest_parent_id` đích. */
        int64_t dest_id = 0;
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
            !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
            return BAD_REQUEST;
        }

        /* Bước 2: Đọc thông tin nguồn và đích; cấm di chuyển root, đích phải là DIR. */
        Resource source, dest;
        r = resource_get(id, &source);
        if (r != RESULT_OK) {
            return r;
        }
        if (source.parent_id == 0) {
            return FORBIDDEN;
        }
        r = resource_get(dest_id, &dest);
        if (r != RESULT_OK) {
            return r;
        }
        if (dest.kind != RESOURCE_DIR) {
            return BAD_REQUEST;
        }

        /* Bước 3: Kiểm tra quyền ở 3 vị trí: owner nguồn, quyền ghi ở cha cũ và quyền ghi ở cha mới. */
        r = acl_can(c->user_id, id, ACTION_MOVE);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, source.parent_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, dest_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }

        /* Bước 4: Kiểm tra cây nguồn không đang bị lock/reservation (`BUSY`). */
        int busy = 0;
        r = lock_busy_tree_checked(id, &busy);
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
        if (busy) {
            return BUSY;
        }

        /* Bước 5: Chống chu trình — không cho di chuyển thư mục vào chính nó hoặc con cháu của nó. */
        int cycle = 0;
        r = resource_is_descendant(dest_id, id, &cycle);
        if (r != RESULT_OK) {
            return r;
        }
        if (cycle) {
            return BAD_REQUEST;
        }

        /* Bước 6: Nếu đích khác cha cũ thì đặt chỗ tên ở đích -> UPDATE parent_id -> nhả đặt chỗ. */
        if (dest_id != source.parent_id) {
            int client_id = (int)(c - clients);
            r = resource_reserve_name(dest_id, source.name, client_id);
            if (r != RESULT_OK) {
                return r;
            }
            r = resource_move(id, dest_id);
            reservation_release(dest_id, source.name, client_id);
            if (r != RESULT_OK) {
                return r;
            }
        }

        /* Bước 7: Trả kết quả `{"id": id, "parent_id": dest_id}`. */
        *data = cJSON_CreateObject();
        if (*data == NULL || !cJSON_AddNumberToObject(*data, "id", (double)id) ||
            !cJSON_AddNumberToObject(*data, "parent_id", (double)dest_id)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }

    return BAD_REQUEST;
}

/**
 * @brief Phát hiện NUL thực hoặc escape NUL trong chuỗi JSON.
 *
 * cJSON lưu chuỗi kết quả theo kiểu C kết thúc bằng NUL, nên ký tự NUL
 * bên trong username/tên sẽ bị cắt. Theo dõi trạng thái chuỗi và dấu escape
 * để không nhầm chuỗi JSON hợp lệ chứa hai dấu gạch chéo trước "u0000".
 *
 * @param[in] text Payload JSON mượn từ caller, không cần kết thúc bằng NUL.
 * @param[in] length Số byte thực trong payload.
 * @return 1 nếu chứa NUL cần từ chối, 0 nếu không.
 */
static int has_nul_character(const char *text, size_t length) {
    int in_string = 0;
    size_t index = 0;
    while (index < length) {
        char ch = text[index];
        if (ch == '\0') {
            return 1;
        }
        if (ch == '"') {
            in_string = !in_string;
            index++;
            continue;
        }
        if (in_string && ch == '\\' && index + 1 < length) {
            if (text[index + 1] == 'u' && index + 5 < length && text[index + 2] == '0' &&
                text[index + 3] == '0' && text[index + 4] == '0' && text[index + 5] == '0') {
                return 1;
            }
            index += 2;
            continue;
        }
        index++;
    }
    return 0;
}

/**
 * @brief Đóng gói kết quả thành JSON chuẩn và xếp 1 frame RESPONSE vào c->send_buf.
 *        Thành công: {"ok":true,"code":"OK","data":{...}}
 *        Thất bại  : {"ok":false,"code":"...","message":"..."}
 *
 * [Caller]: command_dispatch() (và command_copy_finished() ở Ngày 4) gọi ở bước cuối cùng
 *           sau khi đã có mã kết quả `r` và đối tượng `data`. Hàm nhận quyền sở hữu `data`
 *           (tự giải phóng `data` trong mọi trường hợp) và KHÔNG gọi send() trực tiếp.
 *
 * @param[in,out] c    Client nhận phản hồi.
 * @param[in]     r    Mã kết quả xử lý lệnh.
 * @param[in]     data Object JSON dữ liệu (có thể NULL).
 * @return 0 nếu xếp vào hàng đợi gửi thành công, -1 nếu lỗi bộ nhớ hoặc hàng đợi đầy.
 */
static int respond(Client *c, Result r, cJSON *data) {
    cJSON *body = cJSON_CreateObject();
    if (body == NULL) {
        cJSON_Delete(data);
        return -1;
    }

    /* Bước 1: Ghi 2 trường luôn có mặt trong mọi phản hồi là "ok" (true/false) và "code" ("OK"/mã lỗi). */
    const char *code = code_name(r);
    if (cJSON_AddBoolToObject(body, "ok", r == RESULT_OK) == NULL ||
        cJSON_AddStringToObject(body, "code", code) == NULL) {
        cJSON_Delete(data);
        cJSON_Delete(body);
        return -1;
    }

    /* Bước 2: Nếu thành công thì gắn object "data" (nếu NULL như lệnh LOGOUT thì tạo "{}" rỗng);
     * nếu thất bại thì hủy `data` (nếu có) và ghi trường "message" mô tả mã lỗi. */
    if (r == RESULT_OK) {
        if (data == NULL) {
            data = cJSON_CreateObject();
        }
        if (data == NULL || !cJSON_AddItemToObject(body, "data", data)) {
            cJSON_Delete(data);
            cJSON_Delete(body);
            return -1;
        }
        /* Sau cJSON_AddItemToObject, `body` đã sở hữu `data` nên cJSON_Delete(body) sẽ xóa cả hai. */
    } else {
        cJSON_Delete(data);
        if (cJSON_AddStringToObject(body, "message", code) == NULL) {
            cJSON_Delete(body);
            return -1;
        }
    }

    /* Bước 3: Chuyển cây cJSON sang chuỗi JSON gọn (không xuống dòng), rồi xóa cây `body`. */
    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json == NULL) {
        return -1;
    }

    /* Bước 4: Xếp chuỗi JSON thành 1 frame RESPONSE vào c->send_buf rồi free chuỗi tạm. */
    size_t length = strlen(json);
    int queued = (length <= CONTROL_MAX) ? frame_enqueue(c, RESPONSE, json, (uint32_t)length) : -1;
    free(json);
    return queued;
}

/**
 * @brief Xử lý nhóm lệnh cơ bản Ngày 2: PING, REGISTER, LOGIN, LOGOUT, GET_PROFILE, UPDATE_PROFILE.
 *
 * [Caller]: command_dispatch() gọi khi tên lệnh `cmd` không nằm trong nhóm lệnh file/thư mục.
 *           Sau khi hàm trả về mã `Result` (và điền `*data` nếu thành công), command_dispatch()
 *           sẽ gọi respond(c, result, data) để gửi JSON trả lời về cho client.
 *
 * @param[in,out] c    Phiên kết nối hiện tại (LOGIN bật authenticated, LOGOUT xóa phiên).
 * @param[in]     cmd  Tên lệnh lấy từ JSON request.
 * @param[in]     args Object tham số lấy từ JSON request.
 * @param[out]    data Nhận con trỏ cJSON kết quả khi trả về RESULT_OK.
 */
static Result dispatch_auth(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    /* 1. PING: kiểm tra kết nối sống (không cần đăng nhập). */
    if (strcmp(cmd, "PING") == 0) {
        cJSON *pong = cJSON_CreateObject();
        if (pong == NULL || cJSON_AddStringToObject(pong, "message", "PONG") == NULL) {
            cJSON_Delete(pong);
            return INTERNAL_ERROR;
        }
        *data = pong;
        return RESULT_OK;
    }

    /* 2. REGISTER: tạo tài khoản + thư mục gốc 'root' (chỉ khi chưa đăng nhập; xong vẫn chưa tự login). */
    if (strcmp(cmd, "REGISTER") == 0) {
        if (c->authenticated) {
            return INVALID_STATE; /* Đang đăng nhập sẵn -> phải LOGOUT trước. */
        }
        /* Lấy và kiểm tra định dạng username/password từ `args`. */
        const cJSON *user = cJSON_GetObjectItemCaseSensitive(args, "username");
        const cJSON *pass = cJSON_GetObjectItemCaseSensitive(args, "password");
        if (!valid_string(user, FIELD_USERNAME) || !valid_string(pass, FIELD_PASSWORD)) {
            return BAD_REQUEST;
        }

        /* Gọi xuống tầng auth tạo user + thư mục root trong SQLite. */
        Profile profile;
        Result r = auth_register(user->valuestring, pass->valuestring, &profile);
        if (r != RESULT_OK) {
            return r;
        }
        /* Chuyển Profile sang JSON công khai (không có mật khẩu/hash) trả về qua `*data`. */
        *data = profile_json(&profile);
        return (*data != NULL) ? RESULT_OK : INTERNAL_ERROR;
    }

    /* 3. LOGIN: xác thực mật khẩu, nếu đúng thì gắn trạng thái phiên vào chính socket `c` này. */
    if (strcmp(cmd, "LOGIN") == 0) {
        if (c->authenticated) {
            return INVALID_STATE;
        }
        const cJSON *user = cJSON_GetObjectItemCaseSensitive(args, "username");
        const cJSON *pass = cJSON_GetObjectItemCaseSensitive(args, "password");
        if (!valid_string(user, FIELD_USERNAME) || !valid_string(pass, FIELD_PASSWORD)) {
            return BAD_REQUEST;
        }

        /* Gọi auth_login() kiểm tra mật khẩu băm trong DB và đọc Profile + root_id. */
        Profile profile;
        Result r = auth_login(user->valuestring, pass->valuestring, &profile);
        if (r != RESULT_OK) {
            return r;
        }
        *data = profile_json(&profile);
        if (*data == NULL) {
            return INTERNAL_ERROR;
        }

        /* Gắn phiên đăng nhập vào Client: thư mục làm việc hiện tại (`cwd_id`) bắt đầu ở `root_id`. */
        c->authenticated = 1;
        c->user_id = profile.id;
        c->cwd_id = profile.root_id;
        c->root_id = profile.root_id;
        return RESULT_OK;
    }

    /* 4. LOGOUT: nhả khóa tài nguyên, xóa thông tin phiên nhưng vẫn giữ kết nối TCP mở. */
    if (strcmp(cmd, "LOGOUT") == 0) {
        if (!c->authenticated) {
            return UNAUTHENTICATED;
        }
        /* Tính chỉ số slot của client trong mảng `clients` và nhả toàn bộ lock (Ngày 3-4). */
        lock_release_client((int)(c - clients));
        c->authenticated = 0;
        c->user_id = 0;
        c->cwd_id = 0;
        c->root_id = 0;
        return RESULT_OK;
    }

    /* 5. GET_PROFILE: đọc thông tin tài khoản hiện tại theo `c->user_id` từ SQLite. */
    if (strcmp(cmd, "GET_PROFILE") == 0) {
        if (!c->authenticated) {
            return UNAUTHENTICATED;
        }
        Profile profile;
        Result r = auth_profile(c->user_id, &profile);
        if (r != RESULT_OK) {
            return r;
        }
        *data = profile_json(&profile);
        return (*data != NULL) ? RESULT_OK : INTERNAL_ERROR;
    }

    /* 6. UPDATE_PROFILE: đổi `display_name` trong SQLite và trả lại hồ sơ mới nhất. */
    if (strcmp(cmd, "UPDATE_PROFILE") == 0) {
        if (!c->authenticated) {
            return UNAUTHENTICATED;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "display_name");
        if (!valid_string(name, FIELD_DISPLAY_NAME)) {
            return BAD_REQUEST;
        }
        Profile profile;
        Result r = auth_update_profile(c->user_id, name->valuestring, &profile);
        if (r != RESULT_OK) {
            return r;
        }
        *data = profile_json(&profile);
        return (*data != NULL) ? RESULT_OK : INTERNAL_ERROR;
    }

    /* Tên lệnh lạ không thuộc nhóm lệnh hỗ trợ. */
    return BAD_REQUEST;
}

/* [Caller]: command_dispatch() gọi để phân loại 7 lệnh file/thư mục (Ngày 3-4) sang dispatch_resource(). */
static int is_resource_cmd(const char *cmd) {
    return strcmp(cmd, "LIST") == 0 || strcmp(cmd, "CWD") == 0 || strcmp(cmd, "MKDIR") == 0 ||
           strcmp(cmd, "RENAME") == 0 || strcmp(cmd, "DELETE") == 0 || strcmp(cmd, "MOVE") == 0 ||
           strcmp(cmd, "COPY") == 0;
}

/* [Caller]: command_dispatch() gọi ở Ngày 4 để chỉ ghi bảng audit_logs cho đúng 12 lệnh thật (bỏ qua PING). */
static int should_audit_cmd(const char *cmd) {
    return is_resource_cmd(cmd) || strcmp(cmd, "REGISTER") == 0 || strcmp(cmd, "LOGIN") == 0 ||
           strcmp(cmd, "LOGOUT") == 0 || strcmp(cmd, "GET_PROFILE") == 0 ||
           strcmp(cmd, "UPDATE_PROFILE") == 0;
}

/**
 * @brief Nhận 1 frame TLP đã tách, giải mã JSON, gọi handler xử lý lệnh và xếp RESPONSE.
 *
 * [Caller]: Hàm dispatch_buffer() trong server/io/io_multiplexing.c gọi ngay sau khi frame_peek()
 *           trả về FRAME_READY. Sau khi hàm này trả về:
 *           - Trả về 0 : dispatch_buffer() xóa frame vừa xử lý khỏi c->recv_buf bằng memmove().
 *           - Trả về -1: dispatch_buffer() báo về run_server_loop() để ngắt kết nối client ngay.
 *
 * @param[in,out] c Client gửi frame.
 * @param[in]     f Con trỏ tới struct Frame trên Stack (f->payload chỉ mượn vùng nhớ trong c->recv_buf).
 * @return 0 nếu xử lý và xếp RESPONSE xong, -1 nếu sai chiều giao thức hoặc send queue lỗi.
 */
int command_dispatch(Client *c, const Frame *f) {
    /* Bước 1: Kiểm tra loại frame.
     * - Client gửi RESPONSE là sai chiều giao thức -> trả -1 đóng kết nối ngay.
     * - Client gửi FILE_DATA/FILE_END lúc đang chờ lệnh JSON -> trả lỗi INVALID_STATE, giữ kết nối. */
    if (f->type == RESPONSE) {
        return -1;
    }
    if (f->type != REQUEST) {
        return respond(c, INVALID_STATE, NULL);
    }

    /* Bước 2: Copy payload sang mảng tạm `text` và gắn byte '\0' ở cuối để thư viện cJSON đọc được. */
    char text[CONTROL_MAX + 1];
    memcpy(text, f->payload, f->len);
    text[f->len] = '\0';

    const char *end = NULL;
    cJSON *json = cJSON_ParseWithLengthOpts(text, f->len + 1, &end, 1);

    /* Kiểm tra JSON đúng cú pháp, không chứa byte NUL ẩn, không dư ký tự rác ở cuối và là Object {...}. */
    if (json == NULL || has_nul_character(text, f->len) || end != text + f->len ||
        !cJSON_IsObject(json)) {
        cJSON_Delete(json);
        return respond(c, BAD_REQUEST, NULL);
    }

    /* Bước 3: Trích xuất trường "cmd" (tên lệnh dạng chuỗi) và "args" (tham số dạng Object {...}). */
    const cJSON *cmd_item = cJSON_GetObjectItemCaseSensitive(json, "cmd");
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");
    if (!cJSON_IsString(cmd_item) || !cJSON_IsObject(args)) {
        cJSON_Delete(json);
        return respond(c, BAD_REQUEST, NULL);
    }

    const char *cmd = cmd_item->valuestring;
    /* (Ngày 4 - Audit) Chụp trước user_id (để nếu LOGOUT xóa c->user_id về 0 vẫn biết ai vừa logout)
     * và thử lấy trước `args.id` nếu lệnh có gửi ID tài nguyên (DELETE, RENAME, MOVE, COPY...). */
    int64_t actor = c->user_id;
    int64_t resource_id = 0;
    json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &resource_id);

    /* Bước 4: Điều phối lệnh tới đúng hàm xử lý (file/thư mục -> dispatch_resource, còn lại -> dispatch_auth). */
    cJSON *data = NULL;
    Result result = is_resource_cmd(cmd) ? dispatch_resource(c, cmd, args, &data)
                                         : dispatch_auth(c, cmd, args, &data);

    /* (Ngày 4) Riêng lệnh COPY file lớn chạy nền nhiều bước nên chưa ghi audit hay trả RESPONSE ngay lúc này. */
    if (strcmp(cmd, "COPY") == 0 && result == RESULT_OK && c->copy_job) {
        c->copy_source_id = resource_id;
        cJSON_Delete(json);
        return 0;
    }

    /* Bước 5 (Ngày 4 - Audit): Bổ sung actor sau khi LOGIN thành công và resource_id mới sinh trong `data`,
     * sau đó ghi 1 dòng nhật ký vào bảng `audit_logs`. */
    if (actor == 0 && c->user_id > 0) {
        actor = c->user_id;
    }
    if (resource_id == 0 && data != NULL) {
        json_id(cJSON_GetObjectItemCaseSensitive(data, "id"), &resource_id);
    }
    if (should_audit_cmd(cmd)) {
        const cJSON *pending =
            data ? cJSON_GetObjectItemCaseSensitive(data, "cleanup_pending") : NULL;
        const char *detail = (pending && pending->valueint) ? "CLEANUP_PENDING" : NULL;
        if (audit_log(actor, cmd, resource_id, code_name(result), detail) != RESULT_OK) {
            fprintf(stderr, "Audit failed for %s\n", cmd);
        }
    }

    /* Bước 6: Xóa cây JSON request tạm rồi đóng gói kết quả thành frame RESPONSE xếp vào c->send_buf. */
    cJSON_Delete(json);
    return respond(c, result, data);
}

/**
 * @brief Ghi audit_log và xếp frame RESPONSE cuối cùng cho lệnh COPY khi copy_step() xong hoặc lỗi.
 *
 * [Caller]: Hàm run_server_loop() trong server/io/io_multiplexing.c gọi ngay sau copy_cleanup(c)
 *           khi copy_step() trả done == 1 hoặc trả mã lỗi.
 *
 * @param[in,out] c          Client đang thực hiện lệnh COPY.
 * @param[in]     result     Kết quả cuối cùng của tiến trình COPY (RESULT_OK hoặc mã lỗi).
 * @param[in]     created_id ID của bản copy mới (chỉ có ý nghĩa khi result == RESULT_OK).
 * @return 0 nếu đã xếp RESPONSE vào c->send_buf, -1 nếu hết bộ nhớ hoặc send queue lỗi.
 */
int command_copy_finished(Client *c, Result result, int64_t created_id) {
    /* Bước 1: Ghi nhật ký audit_logs (thành công thì ghi ID bản mới, lỗi thì ghi ID file nguồn). */
    int64_t audit_id = (result == RESULT_OK) ? created_id : c->copy_source_id;
    if (audit_log(c->user_id, "COPY", audit_id, code_name(result), NULL) != RESULT_OK) {
        fprintf(stderr, "Audit failed for COPY\n");
    }

    /* Bước 2: Nếu thành công thì đóng gói `{"id": created_id}` vào `data`. */
    cJSON *data = NULL;
    if (result == RESULT_OK) {
        data = cJSON_CreateObject();
        if (data == NULL || !cJSON_AddNumberToObject(data, "id", (double)created_id)) {
            cJSON_Delete(data);
            return -1;
        }
    }

    /* Bước 3: Xóa `copy_source_id` và xếp frame RESPONSE trả về client. */
    c->copy_source_id = 0;
    return respond(c, result, data);
}
