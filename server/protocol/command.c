#include "command.h"
#include "../auth/auth.h"
#include "../copy/copy.h"
#include "../net/stream.h"
#include "../permissions/acl.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../utils/audit.h"
#include <cjson/cJSON.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Đổi mã Result nội bộ thành chuỗi code gửi trong JSON RESPONSE. */
static const char *code_name(Result r) {
    switch (r) {
    case RESULT_OK:       return "OK";
    case BAD_REQUEST:     return "BAD_REQUEST";
    case UNAUTHENTICATED: return "UNAUTHENTICATED";
    case FORBIDDEN:       return "FORBIDDEN";
    case NOT_FOUND:       return "NOT_FOUND";
    case CONFLICT:        return "CONFLICT";
    case BUSY:            return "BUSY";
    case INVALID_STATE:   return "INVALID_STATE";
    case TOO_LARGE:       return "TOO_LARGE";
    case IO_ERROR:        return "IO_ERROR";
    case INTEGRITY_ERROR: return "INTEGRITY_ERROR";
    default:              return "INTERNAL_ERROR";
    }
}

/* Chuyển struct Profile sang object JSON công khai (không trả password/salt/hash). */
static cJSON *profile_json(const Profile *p) {
    cJSON *obj = cJSON_CreateObject();
    if (obj == NULL) return NULL;
    cJSON_AddNumberToObject(obj, "id", (double)p->id);
    cJSON_AddNumberToObject(obj, "root_id", (double)p->root_id);
    cJSON_AddStringToObject(obj, "username", p->username);
    cJSON_AddStringToObject(obj, "display_name", p->display_name);
    return obj;
}

typedef enum { FIELD_USERNAME, FIELD_PASSWORD, FIELD_DISPLAY_NAME } AuthField;

/* Kiểm tra chuỗi đầu vào cho username (3..32 ASCII), password (8..128), display_name (0..100). */
static int valid_string(const cJSON *item, AuthField field) {
    if (!cJSON_IsString(item) || item->valuestring == NULL) return 0;
    const char *s = item->valuestring;
    size_t len = strlen(s);

    if (field == FIELD_USERNAME) {
        if (len < 3 || len > 32) return 0;
        return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == len;
    }
    if (field == FIELD_PASSWORD) {
        return len >= 8 && len <= 128;
    }
    return len <= 100;
}

/* Đọc ID số nguyên dương (>= 1) từ JSON. */
static int json_id(const cJSON *item, int64_t *out) {
    if (!cJSON_IsNumber(item) || item->valuedouble < 1) return 0;
    int64_t v = (int64_t)item->valuedouble;
    if ((double)v != item->valuedouble) return 0;
    *out = v;
    return 1;
}

/* Đọc ID tùy chọn từ args; nếu client không truyền `key` thì dùng giá trị mặc định `fallback`. */
static int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, key);
    if (item == NULL) {
        *out = fallback;
        return 1;
    }
    return json_id(item, out);
}

/* Đóng gói JSON RESPONSE chuẩn rồi xếp frame vào hàng đợi gửi c->send_buf. */
static int respond(Client *c, Result r, cJSON *data) {
    cJSON *body = cJSON_CreateObject();
    if (body == NULL) {
        cJSON_Delete(data);
        return -1;
    }

    const char *code = code_name(r);
    cJSON_AddBoolToObject(body, "ok", r == RESULT_OK);
    cJSON_AddStringToObject(body, "code", code);

    if (r == RESULT_OK) {
        cJSON_AddItemToObject(body, "data", data ? data : cJSON_CreateObject());
    } else {
        cJSON_Delete(data);
        cJSON_AddStringToObject(body, "message", code);
    }

    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json == NULL) return -1;

    int rc = frame_enqueue(c, RESPONSE, json, (uint32_t)strlen(json));
    free(json);
    return rc;
}

/* ==================== NHÓM LỆNH NGÀY 2: PING + AUTH + PROFILE ==================== */

static Result dispatch_auth(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    if (strcmp(cmd, "PING") == 0) {
        *data = cJSON_CreateObject();
        cJSON_AddStringToObject(*data, "message", "PONG");
        return RESULT_OK;
    }

    if (strcmp(cmd, "REGISTER") == 0) {
        if (c->authenticated) return INVALID_STATE;
        const cJSON *u = cJSON_GetObjectItemCaseSensitive(args, "username");
        const cJSON *p = cJSON_GetObjectItemCaseSensitive(args, "password");
        if (!valid_string(u, FIELD_USERNAME) || !valid_string(p, FIELD_PASSWORD)) {
            return BAD_REQUEST;
        }
        Profile profile;
        Result r = auth_register(u->valuestring, p->valuestring, &profile);
        if (r != RESULT_OK) return r;
        *data = profile_json(&profile);
        return RESULT_OK;
    }

    if (strcmp(cmd, "LOGIN") == 0) {
        if (c->authenticated) return INVALID_STATE;
        const cJSON *u = cJSON_GetObjectItemCaseSensitive(args, "username");
        const cJSON *p = cJSON_GetObjectItemCaseSensitive(args, "password");
        if (!valid_string(u, FIELD_USERNAME) || !valid_string(p, FIELD_PASSWORD)) {
            return BAD_REQUEST;
        }
        Profile profile;
        Result r = auth_login(u->valuestring, p->valuestring, &profile);
        if (r != RESULT_OK) return r;

        /* Gắn phiên đăng nhập vào chính socket `c` này. */
        c->authenticated = 1;
        c->user_id = profile.id;
        c->cwd_id = profile.root_id;
        c->root_id = profile.root_id;
        *data = profile_json(&profile);
        return RESULT_OK;
    }

    if (strcmp(cmd, "LOGOUT") == 0) {
        if (!c->authenticated) return UNAUTHENTICATED;
        lock_release_client((int)(c - clients));
        c->authenticated = 0;
        c->user_id = 0;
        c->cwd_id = 0;
        c->root_id = 0;
        return RESULT_OK;
    }

    if (strcmp(cmd, "GET_PROFILE") == 0) {
        if (!c->authenticated) return UNAUTHENTICATED;
        Profile profile;
        Result r = auth_profile(c->user_id, &profile);
        if (r != RESULT_OK) return r;
        *data = profile_json(&profile);
        return RESULT_OK;
    }

    if (strcmp(cmd, "UPDATE_PROFILE") == 0) {
        if (!c->authenticated) return UNAUTHENTICATED;
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "display_name");
        if (!valid_string(name, FIELD_DISPLAY_NAME)) return BAD_REQUEST;
        Profile profile;
        Result r = auth_update_profile(c->user_id, name->valuestring, &profile);
        if (r != RESULT_OK) return r;
        *data = profile_json(&profile);
        return RESULT_OK;
    }

    return BAD_REQUEST;
}

/* ==================== NHÓM LỆNH NGÀY 3-4: EXPLORER + CRUD ==================== */

typedef struct {
    cJSON *items;
    int64_t user_id;
} ListCtx;

/* Callback của resource_list(): lọc quyền ACL rồi thêm từng mục vào mảng JSON `items`. */
static int list_visit(const Resource *r, void *opaque) {
    ListCtx *ctx = opaque;
    Action act = (r->kind == RESOURCE_DIR) ? ACTION_TRAVERSE : ACTION_READ;
    if (acl_can(ctx->user_id, r->id, act) != RESULT_OK) {
        return 0; /* Không có quyền -> bỏ qua mục này. */
    }

    cJSON *item = cJSON_CreateObject();
    if (item == NULL) return -1;

    const char *vis = (r->visibility == PUBLIC) ? "PUBLIC"
                      : (r->visibility == SHARED) ? "SHARED" : "PRIVATE";
    cJSON_AddNumberToObject(item, "id", (double)r->id);
    cJSON_AddNumberToObject(item, "parent_id", (double)r->parent_id);
    cJSON_AddNumberToObject(item, "owner_id", (double)r->owner_id);
    cJSON_AddStringToObject(item, "name", r->name);
    cJSON_AddStringToObject(item, "kind", (r->kind == RESOURCE_DIR) ? "DIR" : "FILE");
    cJSON_AddStringToObject(item, "visibility", vis);
    cJSON_AddNumberToObject(item, "size", (double)r->size);
    cJSON_AddItemToArray(ctx->items, item);
    return 0;
}

static Result dispatch_resource(Client *c, const char *cmd, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;

    int client_slot = (int)(c - clients);
    int64_t id = 0;
    Result r;

    /* 1. CWD: đổi thư mục làm việc hiện tại `c->cwd_id`. */
    if (strcmp(cmd, "CWD") == 0) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) return BAD_REQUEST;
        Resource target;
        if ((r = resource_get(id, &target)) != RESULT_OK) return r;
        if (target.kind != RESOURCE_DIR) return BAD_REQUEST;
        if ((r = acl_can(c->user_id, id, ACTION_TRAVERSE)) != RESULT_OK) return r;

        c->cwd_id = id;
        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "cwd_id", (double)id);
        return RESULT_OK;
    }

    /* 2. LIST: liệt kê con trong thư mục `parent_id` (mặc định `c->cwd_id`), có phân trang. */
    if (strcmp(cmd, "LIST") == 0) {
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) return BAD_REQUEST;

        int64_t after = 0;
        const cJSON *cur = cJSON_GetObjectItemCaseSensitive(args, "after_id");
        if (cur != NULL) {
            if (!cJSON_IsNumber(cur) || cur->valuedouble < 0) return BAD_REQUEST;
            after = (int64_t)cur->valuedouble;
        }

        int limit = 50;
        const cJSON *lim = cJSON_GetObjectItemCaseSensitive(args, "limit");
        if (lim != NULL) {
            if (!cJSON_IsNumber(lim) || lim->valueint < 1 || lim->valueint > 50) return BAD_REQUEST;
            limit = lim->valueint;
        }

        Resource parent;
        if ((r = resource_get(id, &parent)) != RESULT_OK) return r;
        if (parent.kind != RESOURCE_DIR) return BAD_REQUEST;
        if ((r = acl_can(c->user_id, id, ACTION_LIST)) != RESULT_OK) return r;

        *data = cJSON_CreateObject();
        cJSON *items = cJSON_AddArrayToObject(*data, "items");
        ListCtx ctx = {items, c->user_id};
        int64_t next = 0;
        if ((r = resource_list(id, after, limit, list_visit, &ctx, &next)) != RESULT_OK) return r;

        if (next > 0) cJSON_AddNumberToObject(*data, "next_after_id", (double)next);
        else cJSON_AddNullToObject(*data, "next_after_id");
        return RESULT_OK;
    }

    /* 3. MKDIR: tạo thư mục mới dưới `parent_id` (mặc định `c->cwd_id`). */
    if (strcmp(cmd, "MKDIR") == 0) {
        if (!optional_id(args, "parent_id", c->cwd_id, &id)) return BAD_REQUEST;
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) return BAD_REQUEST;
        if ((r = acl_can(c->user_id, id, ACTION_CREATE)) != RESULT_OK) return r;
        if ((r = resource_reserve_name(id, name->valuestring, client_slot)) != RESULT_OK) return r;

        int64_t created = 0;
        r = resource_mkdir(c->user_id, id, name->valuestring, &created);
        reservation_release(id, name->valuestring, client_slot);
        if (r != RESULT_OK) return r;

        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)created);
        return RESULT_OK;
    }

    /* 4. RENAME: đổi tên file/thư mục trong SQLite (cấm đổi tên root, chặn khi BUSY). */
    if (strcmp(cmd, "RENAME") == 0) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) return BAD_REQUEST;
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
        if (!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) return BAD_REQUEST;

        Resource target;
        if ((r = resource_get(id, &target)) != RESULT_OK) return r;
        if (target.parent_id == 0) return FORBIDDEN;
        if ((r = acl_can(c->user_id, id, ACTION_RENAME)) != RESULT_OK) return r;
        if ((r = acl_can(c->user_id, target.parent_id, ACTION_CREATE)) != RESULT_OK) return r;
        if (lock_busy_tree(id) || reservation_busy_tree(id)) return BUSY;

        if (strcmp(target.name, name->valuestring) != 0) {
            r = resource_reserve_name(target.parent_id, name->valuestring, client_slot);
            if (r != RESULT_OK) return r;
            r = resource_rename(id, name->valuestring);
            reservation_release(target.parent_id, name->valuestring, client_slot);
            if (r != RESULT_OK) return r;
        }

        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)id);
        cJSON_AddStringToObject(*data, "name", name->valuestring);
        return RESULT_OK;
    }

    /* 5. COPY: khởi tạo CopyJob chạy từng khúc 64 KiB trong event loop. */
    if (strcmp(cmd, "COPY") == 0) {
        int64_t dest_id = 0;
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
            !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
            return BAD_REQUEST;
        }
        return copy_start(c, id, dest_id);
    }

    /* 6. DELETE: xóa file hoặc thư mục rỗng (cấm xóa root, chặn khi BUSY). */
    if (strcmp(cmd, "DELETE") == 0) {
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) return BAD_REQUEST;
        Resource src;
        if ((r = resource_get(id, &src)) != RESULT_OK) return r;
        if (src.parent_id == 0) return FORBIDDEN;
        if ((r = acl_can(c->user_id, id, ACTION_DELETE)) != RESULT_OK) return r;
        if ((r = acl_can(c->user_id, src.parent_id, ACTION_CREATE)) != RESULT_OK) return r;
        if (lock_busy_tree(id) || reservation_busy_tree(id)) return BUSY;
        if ((r = resource_delete(id)) != RESULT_OK) return r;

        /* Nếu vừa xóa thư mục -> đưa mọi phiên đang đứng trong thư mục đó về root_id. */
        if (src.kind == RESOURCE_DIR) {
            for (int i = 0; i < MAX_CLIENTS; ++i) {
                if (clients[i].fd >= 0 && clients[i].cwd_id == id) {
                    clients[i].cwd_id = clients[i].root_id;
                }
            }
        }

        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)id);
        return RESULT_OK;
    }

    /* 7. MOVE: di chuyển file/thư mục sang cha mới (chặn cycle và BUSY). */
    if (strcmp(cmd, "MOVE") == 0) {
        int64_t dest_id = 0;
        if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id) ||
            !json_id(cJSON_GetObjectItemCaseSensitive(args, "dest_parent_id"), &dest_id)) {
            return BAD_REQUEST;
        }

        Resource src, dst;
        if ((r = resource_get(id, &src)) != RESULT_OK) return r;
        if (src.parent_id == 0) return FORBIDDEN;
        if ((r = resource_get(dest_id, &dst)) != RESULT_OK) return r;
        if (dst.kind != RESOURCE_DIR) return BAD_REQUEST;

        if ((r = acl_can(c->user_id, id, ACTION_MOVE)) != RESULT_OK) return r;
        if ((r = acl_can(c->user_id, src.parent_id, ACTION_CREATE)) != RESULT_OK) return r;
        if ((r = acl_can(c->user_id, dest_id, ACTION_CREATE)) != RESULT_OK) return r;
        if (lock_busy_tree(id) || reservation_busy_tree(id)) return BUSY;

        int cycle = 0;
        if ((r = resource_is_descendant(dest_id, id, &cycle)) != RESULT_OK) return r;
        if (cycle) return BAD_REQUEST;

        if (dest_id != src.parent_id) {
            if ((r = resource_reserve_name(dest_id, src.name, client_slot)) != RESULT_OK) return r;
            r = resource_move(id, dest_id);
            reservation_release(dest_id, src.name, client_slot);
            if (r != RESULT_OK) return r;
        }

        *data = cJSON_CreateObject();
        cJSON_AddNumberToObject(*data, "id", (double)id);
        cJSON_AddNumberToObject(*data, "parent_id", (double)dest_id);
        return RESULT_OK;
    }

    return BAD_REQUEST;
}

/* ==================== BỘ ĐIỀU PHỐI CHÍNH ==================== */

static int is_resource_cmd(const char *cmd) {
    return strcmp(cmd, "LIST") == 0 || strcmp(cmd, "CWD") == 0 || strcmp(cmd, "MKDIR") == 0 ||
           strcmp(cmd, "RENAME") == 0 || strcmp(cmd, "DELETE") == 0 || strcmp(cmd, "MOVE") == 0 ||
           strcmp(cmd, "COPY") == 0;
}

/* Nhận 1 frame TLP, parse JSON, chạy handler, ghi audit_log và xếp RESPONSE. */
int command_dispatch(Client *c, const Frame *f) {
    if (f->type == RESPONSE) return -1; /* Client gửi RESPONSE là sai chiều -> đóng socket. */
    if (f->type != REQUEST) return respond(c, INVALID_STATE, NULL);

    /* Copy payload thêm '\0' rồi parse bằng cJSON_Parse(). */
    char text[CONTROL_MAX + 1];
    memcpy(text, f->payload, f->len);
    text[f->len] = '\0';

    cJSON *json = cJSON_Parse(text);
    if (!cJSON_IsObject(json)) {
        cJSON_Delete(json);
        return respond(c, BAD_REQUEST, NULL);
    }

    const cJSON *cmd_item = cJSON_GetObjectItemCaseSensitive(json, "cmd");
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");
    if (!cJSON_IsString(cmd_item) || !cJSON_IsObject(args)) {
        cJSON_Delete(json);
        return respond(c, BAD_REQUEST, NULL);
    }

    const char *cmd = cmd_item->valuestring;
    int64_t actor = c->user_id; /* Chụp trước (phòng trường hợp LOGOUT xóa c->user_id). */
    int64_t res_id = 0;
    json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &res_id);

    cJSON *data = NULL;
    Result r = is_resource_cmd(cmd) ? dispatch_resource(c, cmd, args, &data)
                                    : dispatch_auth(c, cmd, args, &data);

    /* COPY chạy nhiều lượt nên chưa ghi audit hay trả RESPONSE ngay lúc này. */
    if (strcmp(cmd, "COPY") == 0 && r == RESULT_OK && c->copy_job != NULL) {
        c->copy_source_id = res_id;
        cJSON_Delete(json);
        return 0;
    }

    /* Ghi audit_log cho các lệnh (bỏ qua PING). */
    if (actor == 0 && c->user_id > 0) actor = c->user_id;
    if (res_id == 0 && data != NULL) json_id(cJSON_GetObjectItemCaseSensitive(data, "id"), &res_id);
    if (strcmp(cmd, "PING") != 0) {
        audit_log(actor, cmd, res_id, code_name(r), NULL);
    }

    cJSON_Delete(json);
    return respond(c, r, data);
}

/* Ghi audit và gửi RESPONSE cuối khi lệnh COPY hoàn tất hoặc thất bại. */
int command_copy_finished(Client *c, Result result, int64_t created_id) {
    int64_t audit_id = (result == RESULT_OK) ? created_id : c->copy_source_id;
    audit_log(c->user_id, "COPY", audit_id, code_name(result), NULL);

    cJSON *data = NULL;
    if (result == RESULT_OK) {
        data = cJSON_CreateObject();
        cJSON_AddNumberToObject(data, "id", (double)created_id);
    }
    c->copy_source_id = 0;
    return respond(c, result, data);
}
