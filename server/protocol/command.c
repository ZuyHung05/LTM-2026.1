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
 * @brief đổi mã Result nội bộ thành mã lỗi gửi qua protocol.
 * Đầu vào: r là kết quả từ dispatcher/auth.
 * Đầu ra: con trỏ tới chuỗi hằng, caller không được free.
 * @param[in] r tài nguyên hoặc mã kết quả đầu vào.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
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
 * @brief chuyển Profile thành JSON chỉ chứa thông tin công khai.
 * Đầu vào: p mượn từ caller, đã được auth điền đủ.
 * Đầu ra: object cJSON thuộc caller, hoặc NULL nếu hết bộ nhớ.
 * Khi tạo dở mà lỗi, hàm tự xóa object và các field đã thêm.
 * @param[in] p giá trị đầu vào của hàm.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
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

/**
 * @brief kiểm kiểu, độ dài và tập ký tự của một trường auth.
 * Đầu vào: item mượn từ cây JSON; kind 0=username, 1=password,
 * 2=display_name. Đầu ra: 1 hợp lệ, 0 sai; không sửa item.
 * @param[in] item mục JSON hoặc tài nguyên đầu vào.
 * @param[in] kind loại chuỗi cần kiểm tra.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
static int valid_string(const cJSON *item, int kind) {
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return 0;
    }
    size_t length = strlen(item->valuestring);
    if (kind == 0) {
        if (length < 3 || length > 32) {
            return 0;
        }
        if (strspn(item->valuestring,
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != length) {
            return 0;
        }
    } else if (kind == 1) {
        if (length < 8 || length > 128) {
            return 0;
        }
    } else if (length > 100) {
        return 0;
    }
    return 1;
}

/**
 * @brief Đọc id JSON nguyên dương, tránh mất chính xác trên client JavaScript.
 * @param[in] item mục JSON hoặc tài nguyên đầu vào.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 * item mượn; trả 1 nếu hợp lệ và ghi out, 0 nếu thiếu/sai kiểu.
 */
static int json_id(const cJSON *item, int64_t *out) {
    if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble) || item->valuedouble < 1 ||
        item->valuedouble > 9007199254740991.0 || floor(item->valuedouble) != item->valuedouble) {
        return 0;
    }
    *out = (int64_t)item->valuedouble;
    return 1;
}

/**
 * @brief Đọc tham số id tùy chọn; nếu thiếu lấy mặc định, nếu sai trả 0.
 * @param[in] args object tham số JSON mượn từ request.
 * @param[in] key storage key do server tạo.
 * @param[in] fallback ID mặc định nếu tham số vắng.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 * args mượn, out thuộc caller.
 */
static int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, key);
    if (!item) {
        *out = fallback;
        return 1;
    }
    return json_id(item, out);
}

typedef struct {
    cJSON *items;
    int64_t user;
    size_t bytes;
    int full;
} ListContext;

/**
 * @brief Thêm item được quyền đọc vào response; callback chỉ mượn Resource.
 * @param[in] r tài nguyên hoặc mã kết quả đầu vào.
 * @param[in] opaque ngữ cảnh callback do caller truyền.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 * Trả 0 để tiếp tục, -1 nếu hết bộ nhớ; item bị cấm được bỏ qua.
 */
static int list_visit(const Resource *r, void *opaque) {
    ListContext *ctx = opaque;
    Action action = r->kind == RESOURCE_DIR ? ACTION_TRAVERSE : ACTION_READ;
    if (acl_can(ctx->user, r->id, action) != RESULT_OK) {
        return 0;
    }
    cJSON *item = cJSON_CreateObject();
    if (!item) {
        return -1;
    }
    const char *visibility = "PRIVATE";
    if (r->visibility == PUBLIC) {
        visibility = "PUBLIC";
    } else if (r->visibility == SHARED) {
        visibility = "SHARED";
    }
    int ok = cJSON_AddNumberToObject(item, "id", (double)r->id) &&
             cJSON_AddNumberToObject(item, "parent_id", (double)r->parent_id) &&
             cJSON_AddNumberToObject(item, "owner_id", (double)r->owner_id) &&
             cJSON_AddStringToObject(item, "name", r->name) &&
             cJSON_AddStringToObject(item, "kind", r->kind == RESOURCE_DIR ? "DIR" : "FILE") &&
             cJSON_AddStringToObject(item, "visibility", visibility) &&
             cJSON_AddNumberToObject(item, "size", (double)r->size);
    if (!ok) {
        cJSON_Delete(item);
        return -1;
    }
    char *serialized = cJSON_PrintUnformatted(item);
    if (!serialized) {
        cJSON_Delete(item);
        return -1;
    }
    size_t size = strlen(serialized);
    free(serialized);
    if (ctx->bytes + size + 256 > CONTROL_MAX) {
        ctx->full = 1;
        cJSON_Delete(item);
        return 1;
    }
    ctx->bytes += size + 1;
    cJSON_AddItemToArray(ctx->items, item);
    return 0;
}

/**
 * @brief Xử lý bốn lệnh ngày 3. Client/args mượn, data thuộc caller khi OK.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @param[in] cmd tên lệnh từ request.
 * @param[in] args object tham số JSON mượn từ request.
 * @param[out] data nơi nhận object JSON kết quả.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 * Kiểm session rồi tham số, ACL, lock; chỉ sửa cwd sau khi thành công.
 */
static Result dispatch_resource(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t id = 0;
    Result r = BAD_REQUEST;
    if (!strcmp(cmd, "CWD")) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        Resource target;
        r = resource_get(id, &target);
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
        *data = cJSON_CreateObject();
        if (!*data) {
            return INTERNAL_ERROR;
        }
        if (!cJSON_AddNumberToObject(*data, "cwd_id", (double)id)) {
            return INTERNAL_ERROR;
        }
        c->cwd_id = id;
        return RESULT_OK;
    }
    if (!strcmp(cmd, "LIST")) {
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) {
            return BAD_REQUEST;
        }
        int64_t after = 0;
        const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(args, "after_id");
        if (cursor && (!cJSON_IsNumber(cursor) || cursor->valuedouble < 0 ||
                       cursor->valuedouble > 9007199254740991.0 ||
                       floor(cursor->valuedouble) != cursor->valuedouble)) {
            return BAD_REQUEST;
        }
        if (cursor) {
            after = (int64_t)cursor->valuedouble;
        }
        int limit = 50;
        const cJSON *limit_item = cJSON_GetObjectItemCaseSensitive(args, "limit");
        if (limit_item) {
            if (!cJSON_IsNumber(limit_item) || limit_item->valuedouble < 1 ||
                limit_item->valuedouble > 100 ||
                floor(limit_item->valuedouble) != limit_item->valuedouble) {
                return BAD_REQUEST;
            }
            limit = limit_item->valueint;
        }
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
        *data = cJSON_CreateObject();
        if (!*data) {
            return INTERNAL_ERROR;
        }
        cJSON *items = cJSON_AddArrayToObject(*data, "items");
        if (!items) {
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
        if (next) {
            if (!cJSON_AddNumberToObject(*data, "next_after_id", (double)next)) {
                return INTERNAL_ERROR;
            }
        } else if (!cJSON_AddNullToObject(*data, "next_after_id")) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }
    if (!strcmp(cmd, "MKDIR")) {
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) {
            return BAD_REQUEST;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
            return BAD_REQUEST;
        }
        r = acl_can(c->user_id, id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }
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
        *data = cJSON_CreateObject();
        if (!*data) {
            return INTERNAL_ERROR;
        }
        if (!cJSON_AddNumberToObject(*data, "id", (double)created)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }
    if (!strcmp(cmd, "RENAME")) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) {
            return BAD_REQUEST;
        }
        Resource target;
        r = resource_get(id, &target);
        if (r != RESULT_OK) {
            return r;
        }
        if (target.parent_id == 0) {
            return FORBIDDEN;
        }
        r = acl_can(c->user_id, id, ACTION_RENAME);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, target.parent_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }
        if (lock_busy_tree(id) || reservation_busy_tree(id)) {
            return BUSY;
        }
        if (strcmp(target.name, name->valuestring)) {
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
        *data = cJSON_CreateObject();
        if (!*data) {
            return INTERNAL_ERROR;
        }
        if (!cJSON_AddNumberToObject(*data, "id", (double)id) ||
            !cJSON_AddStringToObject(*data, "name", name->valuestring)) {
            return INTERNAL_ERROR;
        }
        return RESULT_OK;
    }
    if (!strcmp(cmd, "DELETE") || !strcmp(cmd, "MOVE") || !strcmp(cmd, "COPY")) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) {
            return BAD_REQUEST;
        }
        int64_t destination = 0;
        if (strcmp(cmd, "DELETE") != 0 &&
            !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &destination)) {
            return BAD_REQUEST;
        }
        Resource source;
        r = resource_get(id, &source);
        if (r != RESULT_OK) {
            return r;
        }
        if (!strcmp(cmd, "COPY")) {
            return copy_start(c, id, destination);
        }
        if (source.parent_id == 0) {
            return FORBIDDEN;
        }
        r = acl_can(c->user_id, id, !strcmp(cmd, "DELETE") ? ACTION_DELETE : ACTION_MOVE);
        if (r != RESULT_OK) {
            return r;
        }
        r = acl_can(c->user_id, source.parent_id, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }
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
        if (!strcmp(cmd, "DELETE")) {
            int cleanup_pending = 0;
            r = resource_delete(id, &cleanup_pending);
            if (r != RESULT_OK) {
                return r;
            }
            if (source.kind == RESOURCE_DIR) {
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].fd >= 0 && clients[i].cwd_id == id) {
                        clients[i].cwd_id = clients[i].root_id;
                    }
                }
            }
            *data = cJSON_CreateObject();
            if (!*data) {
                return INTERNAL_ERROR;
            }
            if (!cJSON_AddNumberToObject(*data, "id", (double)id) ||
                !cJSON_AddBoolToObject(*data, "cleanup_pending", cleanup_pending)) {
                return INTERNAL_ERROR;
            }
            return RESULT_OK;
        }
        Resource dest;
        r = resource_get(destination, &dest);
        if (r != RESULT_OK) {
            return r;
        }
        if (dest.kind != RESOURCE_DIR) {
            return BAD_REQUEST;
        }
        r = acl_can(c->user_id, destination, ACTION_CREATE);
        if (r != RESULT_OK) {
            return r;
        }
        int cycle = 0;
        r = resource_is_descendant(destination, id, &cycle);
        if (r != RESULT_OK) {
            return r;
        }
        if (cycle) {
            return BAD_REQUEST;
        }
        if (destination != source.parent_id) {
            int client_id = (int)(c - clients);
            r = resource_reserve_name(destination, source.name, client_id);
            if (r != RESULT_OK) {
                return r;
            }
            r = resource_move(id, destination);
            reservation_release(destination, source.name, client_id);
            if (r != RESULT_OK) {
                return r;
            }
        }
        *data = cJSON_CreateObject();
        if (!*data) {
            return INTERNAL_ERROR;
        }
        if (!cJSON_AddNumberToObject(*data, "id", (double)id) ||
            !cJSON_AddNumberToObject(*data, "parent_id", (double)destination)) {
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
 * @brief tạo JSON RESPONSE và xếp frame vào send queue của client.
 * Đầu vào: c là client, r là mã kết quả; hàm nhận ownership của data.
 * Đầu ra: 0 nếu queue đã copy response, -1 nếu cấp phát/queue lỗi.
 * Hàm không gửi trực tiếp; data và JSON tạm đều được giải phóng.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @param[in] r tài nguyên hoặc mã kết quả đầu vào.
 * @param[out] data nơi nhận object JSON kết quả.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
static int respond(Client *c, Result r, cJSON *data) {
    cJSON *body = cJSON_CreateObject();
    if (body == NULL) {
        cJSON_Delete(data);
        return -1;
    }

    int built = 1;
    if (cJSON_AddBoolToObject(body, "ok", r == RESULT_OK) == NULL ||
        cJSON_AddStringToObject(body, "code", code_name(r)) == NULL) {
        built = 0;
    }
    if (r == RESULT_OK) {
        if (data == NULL) {
            data = cJSON_CreateObject();
        }
        if (data == NULL || !cJSON_AddItemToObject(body, "data", data)) {
            built = 0;
        } else {
            /* Thành công: body sở hữu data và sẽ xóa nó cùng body. */
            data = NULL;
        }
    } else if (cJSON_AddStringToObject(body, "message", code_name(r)) == NULL) {
        built = 0;
    }
    cJSON_Delete(data);

    char *json = NULL;
    if (built) {
        json = cJSON_PrintUnformatted(body);
    }
    cJSON_Delete(body);
    if (json == NULL) {
        return -1;
    }

    size_t length = strlen(json);
    int queued = -1;
    if (length <= CONTROL_MAX) {
        queued = frame_enqueue(c, RESPONSE, json, (uint32_t)length);
    }
    free(json);
    return queued;
}

/**
 * @brief xử lý PING và các lệnh auth/profile đã hỗ trợ.
 * Đầu vào: c là session socket, cmd/args mượn từ cây JSON;
 * data là nơi trả object thành công và chuyển ownership cho caller.
 * Đầu ra: Result; LOGIN/LOGOUT thành công thay đổi trạng thái c.
 * Lệnh chưa có handler trả BAD_REQUEST, không gọi API chưa implement.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @param[in] cmd tên lệnh từ request.
 * @param[in] args object tham số JSON mượn từ request.
 * @param[out] data nơi nhận object JSON kết quả.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
static Result dispatch_auth(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    if (strcmp(cmd, "PING") == 0) {
        cJSON *pong = cJSON_CreateObject();
        if (pong == NULL) {
            return INTERNAL_ERROR;
        }
        if (cJSON_AddStringToObject(pong, "message", "PONG") == NULL) {
            cJSON_Delete(pong);
            return INTERNAL_ERROR;
        }
        *data = pong;
        return RESULT_OK;
    }

    if (strcmp(cmd, "REGISTER") == 0 || strcmp(cmd, "LOGIN") == 0) {
        if (c->authenticated) {
            return INVALID_STATE;
        }
        const cJSON *user = cJSON_GetObjectItemCaseSensitive(args, "username");
        const cJSON *password = cJSON_GetObjectItemCaseSensitive(args, "password");
        if (!valid_string(user, 0) || !valid_string(password, 1)) {
            return BAD_REQUEST;
        }

        Profile profile;
        Result result;
        if (strcmp(cmd, "REGISTER") == 0) {
            result = auth_register(user->valuestring, password->valuestring, &profile);
        } else {
            result = auth_login(user->valuestring, password->valuestring, &profile);
        }
        if (result != RESULT_OK) {
            return result;
        }
        *data = profile_json(&profile);
        if (*data == NULL) {
            return INTERNAL_ERROR;
        }
        if (strcmp(cmd, "LOGIN") == 0) {
            c->authenticated = 1;
            c->user_id = profile.id;
            c->cwd_id = profile.root_id;
            c->root_id = profile.root_id;
        }
        return RESULT_OK;
    }

    if (strcmp(cmd, "LOGOUT") != 0 && strcmp(cmd, "GET_PROFILE") != 0 &&
        strcmp(cmd, "UPDATE_PROFILE") != 0) {
        return BAD_REQUEST;
    }
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    if (strcmp(cmd, "LOGOUT") == 0) {
        lock_release_client((int)(c - clients));
        c->authenticated = 0;
        c->user_id = 0;
        c->cwd_id = 0;
        c->root_id = 0;
        return RESULT_OK;
    }

    Profile profile;
    Result result;
    if (strcmp(cmd, "GET_PROFILE") == 0) {
        result = auth_profile(c->user_id, &profile);
    } else {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "display_name");
        if (!valid_string(name, 2)) {
            return BAD_REQUEST;
        }
        result = auth_update_profile(c->user_id, name->valuestring, &profile);
    }
    if (result != RESULT_OK) {
        return result;
    }
    *data = profile_json(&profile);
    if (*data == NULL) {
        return INTERNAL_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief nhận một frame đã parse, thực hiện lệnh và enqueue RESPONSE.
 * Đầu vào: c là client, f mượn payload từ recv buffer còn hiệu lực.
 * Đầu ra: 0 khi response đã copy; -1 nếu frame sai chiều hoặc queue lỗi.
 * Cây JSON tạm được xóa trước khi trả; không giữ con trỏ vào recv buffer.
 * @param[in] c client đang xử lý; hàm chỉ mượn con trỏ.
 * @param[in] f giá trị đầu vào của hàm.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int command_dispatch(Client *c, const Frame *f) {
    if (f->type == RESPONSE) {
        return -1;
    }
    if (f->type != REQUEST) {
        return respond(c, INVALID_STATE, NULL);
    }

    /* Payload không có NUL kết thúc; copy thêm một byte trước khi parse JSON. */
    char text[CONTROL_MAX + 1];
    memcpy(text, f->payload, f->len);
    text[f->len] = '\0';
    const char *end = NULL;
    cJSON *json = cJSON_ParseWithLengthOpts(text, f->len + 1, &end, 1);
    Result result = BAD_REQUEST;
    cJSON *data = NULL;

    if (json != NULL && !has_nul_character(text, f->len) && end == text + f->len &&
        cJSON_IsObject(json)) {
        const cJSON *cmd = cJSON_GetObjectItemCaseSensitive(json, "cmd");
        const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");
        if (cJSON_IsString(cmd) && cJSON_IsObject(args)) {
            int64_t actor = c->user_id;
            int64_t resource_id = 0;
            json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &resource_id);
            if (!strcmp(cmd->valuestring, "LIST") || !strcmp(cmd->valuestring, "CWD") ||
                !strcmp(cmd->valuestring, "MKDIR") || !strcmp(cmd->valuestring, "RENAME") ||
                !strcmp(cmd->valuestring, "DELETE") || !strcmp(cmd->valuestring, "MOVE") ||
                !strcmp(cmd->valuestring, "COPY")) {
                result = dispatch_resource(c, cmd->valuestring, args, &data);
            } else {
                result = dispatch_auth(c, cmd->valuestring, args, &data);
            }
            if (!strcmp(cmd->valuestring, "COPY") && result == RESULT_OK && c->copy_job) {
                c->copy_source_id = resource_id;
                cJSON_Delete(json);
                return 0;
            }
            if (actor == 0 && c->user_id > 0) {
                actor = c->user_id;
            }
            if (resource_id == 0 && data) {
                json_id(cJSON_GetObjectItemCaseSensitive(data, "id"), &resource_id);
            }
            const char *known = "|REGISTER|LOGIN|LOGOUT|GET_PROFILE|UPDATE_PROFILE|LIST|CWD|MKDIR|"
                                "RENAME|DELETE|MOVE|COPY|";
            char action[80];
            if (strlen(cmd->valuestring) < sizeof(action) - 2) {
                snprintf(action, sizeof(action), "|%s|", cmd->valuestring);
                const cJSON *pending_item = data ?
                    cJSON_GetObjectItemCaseSensitive(data, "cleanup_pending") : NULL;
                const char *detail = pending_item && pending_item->valueint ?
                    "CLEANUP_PENDING" : NULL;
                if (strcmp(cmd->valuestring, "PING") != 0 && strstr(known, action) &&
                    audit_log(actor, cmd->valuestring, resource_id, code_name(result), detail) !=
                        RESULT_OK) {
                    fprintf(stderr, "Audit failed for %s\n", cmd->valuestring);
                }
            }
        }
    }
    cJSON_Delete(json);
    return respond(c, result, data);
}

/**
 * @brief Xếp response cuối của COPY sau khi job đã commit hoặc thất bại.
 * @param[in,out] c Client sở hữu send queue và phiên.
 * @param[in] result Kết quả cuối của job.
 * @param[in] created_id ID file mới khi thành công.
 * @return 0 nếu queue đã nhận frame, -1 nếu không thể gửi.
 */
int command_copy_finished(Client *c, Result result, int64_t created_id) {
    int64_t audit_id = result == RESULT_OK ? created_id : c->copy_source_id;
    if (audit_log(c->user_id, "COPY", audit_id, code_name(result), NULL) != RESULT_OK) {
        fprintf(stderr, "Audit failed for COPY\n");
    }
    cJSON *data = NULL;
    if (result == RESULT_OK) {
        data = cJSON_CreateObject();
        if (!data || !cJSON_AddNumberToObject(data, "id", (double)created_id)) {
            cJSON_Delete(data);
            return -1;
        }
    }
    c->copy_source_id = 0;
    return respond(c, result, data);
}
