#include "command.h"
#include "../net/stream.h"
#include "../auth/auth.h"
#include "../resources/resource.h"
#include "../resources/locks.h"
#include "../permissions/acl.h"
#include <cjson/cJSON.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>

/*
 * Chức năng: đổi mã Result nội bộ thành mã lỗi gửi qua protocol.
 * Đầu vào: r là kết quả từ dispatcher/auth.
 * Đầu ra: con trỏ tới chuỗi hằng, caller không được free.
 */
static const char *code_name(Result r) {
    switch (r) {
    case RESULT_OK: return "OK";
    case BAD_REQUEST: return "BAD_REQUEST";
    case UNAUTHENTICATED: return "UNAUTHENTICATED";
    case FORBIDDEN: return "FORBIDDEN";
    case NOT_FOUND: return "NOT_FOUND";
    case CONFLICT: return "CONFLICT";
    case BUSY: return "BUSY";
    case INVALID_STATE: return "INVALID_STATE";
    case TOO_LARGE: return "TOO_LARGE";
    case IO_ERROR: return "IO_ERROR";
    case INTEGRITY_ERROR: return "INTEGRITY_ERROR";
    default: return "INTERNAL_ERROR";
    }
}

/*
 * Chức năng: chuyển Profile thành JSON chỉ chứa thông tin công khai.
 * Đầu vào: p mượn từ caller, đã được auth điền đủ.
 * Đầu ra: object cJSON thuộc caller, hoặc NULL nếu hết bộ nhớ.
 * Khi tạo dở mà lỗi, hàm tự xóa object và các field đã thêm.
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

/*
 * Chức năng: kiểm kiểu, độ dài và tập ký tự của một trường auth.
 * Đầu vào: item mượn từ cây JSON; kind 0=username, 1=password,
 * 2=display_name. Đầu ra: 1 hợp lệ, 0 sai; không sửa item.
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
        for (size_t i = 0; i < length; ++i) {
            char ch = item->valuestring[i];
            int letter = (ch >= 'a' && ch <= 'z') ||
                         (ch >= 'A' && ch <= 'Z');
            int digit = ch >= '0' && ch <= '9';
            if (!letter && !digit && ch != '_') {
                return 0;
            }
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

/* Đọc id JSON nguyên dương, tránh mất chính xác trên client JavaScript.
 * item mượn; trả 1 nếu hợp lệ và ghi out, 0 nếu thiếu/sai kiểu. */
static int json_id(const cJSON *item,int64_t *out) {
    if(!cJSON_IsNumber(item) || !isfinite(item->valuedouble) ||
       item->valuedouble<1 || item->valuedouble>9007199254740991.0 ||
       floor(item->valuedouble)!=item->valuedouble) return 0;
    *out=(int64_t)item->valuedouble; return 1;
}

/* Đọc tham số id tùy chọn; nếu thiếu lấy mặc định, nếu sai trả 0.
 * args mượn, out thuộc caller. */
static int optional_id(const cJSON *args,const char *key,int64_t fallback,int64_t *out) {
    const cJSON *item=cJSON_GetObjectItemCaseSensitive(args,key);
    if(!item) { *out=fallback; return 1; }
    return json_id(item,out);
}

typedef struct { cJSON *items; int64_t user; size_t bytes; int full; } ListContext;

/* Thêm item được quyền đọc vào response; callback chỉ mượn Resource.
 * Trả 0 để tiếp tục, -1 nếu hết bộ nhớ; item bị cấm được bỏ qua. */
static int list_visit(const Resource *r,void *opaque) {
    ListContext *ctx=opaque;
    Action action=r->kind==RESOURCE_DIR?ACTION_TRAVERSE:ACTION_READ;
    if(acl_can(ctx->user,r->id,action)!=RESULT_OK) return 0;
    cJSON *item=cJSON_CreateObject(); if(!item) return -1;
    int ok=cJSON_AddNumberToObject(item,"id",(double)r->id) &&
           cJSON_AddNumberToObject(item,"parent_id",(double)r->parent_id) &&
           cJSON_AddNumberToObject(item,"owner_id",(double)r->owner_id) &&
           cJSON_AddStringToObject(item,"name",r->name) &&
           cJSON_AddStringToObject(item,"kind",r->kind==RESOURCE_DIR?"DIR":"FILE") &&
           cJSON_AddStringToObject(item,"visibility",r->visibility==PUBLIC?"PUBLIC":r->visibility==SHARED?"SHARED":"PRIVATE") &&
           cJSON_AddNumberToObject(item,"size",(double)r->size);
    if(!ok) { cJSON_Delete(item); return -1; }
    char *serialized=cJSON_PrintUnformatted(item);
    if(!serialized) { cJSON_Delete(item); return -1; }
    size_t size=strlen(serialized); free(serialized);
    if(ctx->bytes+size+256>CONTROL_MAX) { ctx->full=1; cJSON_Delete(item); return 1; }
    ctx->bytes+=size+1;
    cJSON_AddItemToArray(ctx->items,item); return 0;
}

/* Xử lý bốn lệnh ngày 3. Client/args mượn, data thuộc caller khi OK.
 * Kiểm session rồi tham số, ACL, lock; chỉ sửa cwd sau khi thành công. */
static Result dispatch_resource(Client *c,const char *cmd,const cJSON *args,cJSON **data) {
    if(!c->authenticated) return UNAUTHENTICATED;
    int64_t id=0; Result r=BAD_REQUEST;
    if(!strcmp(cmd,"CWD")) {
        if(!json_id(cJSON_GetObjectItemCaseSensitive(args,"id"),&id)) return BAD_REQUEST;
        Resource target; r=resource_get(id,&target);
        if(r!=RESULT_OK) return r;
        if(target.kind!=RESOURCE_DIR) return BAD_REQUEST;
        r=acl_can(c->user_id,id,ACTION_TRAVERSE);
        if(r!=RESULT_OK) return r;
        *data=cJSON_CreateObject(); if(!*data) return INTERNAL_ERROR;
        if(!cJSON_AddNumberToObject(*data,"cwd_id",(double)id)) return INTERNAL_ERROR;
        c->cwd_id=id; return RESULT_OK;
    }
    if(!strcmp(cmd,"LIST")) {
        if(!optional_id(args,"parent_id",c->cwd_id,&id)) return BAD_REQUEST;
        int64_t after=0; const cJSON *cursor=cJSON_GetObjectItemCaseSensitive(args,"after_id");
        if(cursor && (!cJSON_IsNumber(cursor) || cursor->valuedouble<0 ||
           cursor->valuedouble>9007199254740991.0 || floor(cursor->valuedouble)!=cursor->valuedouble)) return BAD_REQUEST;
        if(cursor) after=(int64_t)cursor->valuedouble;
        int limit=50; const cJSON *limit_item=cJSON_GetObjectItemCaseSensitive(args,"limit");
        if(limit_item) { if(!cJSON_IsNumber(limit_item) || limit_item->valuedouble<1 || limit_item->valuedouble>100 || floor(limit_item->valuedouble)!=limit_item->valuedouble) return BAD_REQUEST; limit=limit_item->valueint; }
        Resource parent; r=resource_get(id,&parent); if(r!=RESULT_OK) return r;
        if(parent.kind!=RESOURCE_DIR) return BAD_REQUEST;
        r=acl_can(c->user_id,id,ACTION_LIST); if(r!=RESULT_OK) return r;
        *data=cJSON_CreateObject(); if(!*data) return INTERNAL_ERROR;
        cJSON *items=cJSON_AddArrayToObject(*data,"items"); if(!items) return INTERNAL_ERROR;
        ListContext context={items,c->user_id,128,0}; int64_t next=0;
        r=resource_list(id,after,limit,list_visit,&context,&next); if(r!=RESULT_OK) return r;
        if(context.full && next==0) next=after;
        if(next) { if(!cJSON_AddNumberToObject(*data,"next_after_id",(double)next)) return INTERNAL_ERROR; }
        else if(!cJSON_AddNullToObject(*data,"next_after_id")) return INTERNAL_ERROR;
        return RESULT_OK;
    }
    if(!strcmp(cmd,"MKDIR")) {
        if(!optional_id(args,"parent_id",c->cwd_id,&id)) return BAD_REQUEST;
        const cJSON *name=cJSON_GetObjectItemCaseSensitive(args,"name");
        if(!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) return BAD_REQUEST;
        r=acl_can(c->user_id,id,ACTION_CREATE); if(r!=RESULT_OK) return r;
        int client=(int)(c-clients);
        r=resource_reserve_name(id,name->valuestring,client); if(r!=RESULT_OK) return r;
        int64_t created=0; r=resource_mkdir(c->user_id,id,name->valuestring,&created);
        reservation_release(id,name->valuestring,client); if(r!=RESULT_OK) return r;
        *data=cJSON_CreateObject(); if(!*data) return INTERNAL_ERROR;
        if(!cJSON_AddNumberToObject(*data,"id",(double)created)) return INTERNAL_ERROR;
        return RESULT_OK;
    }
    if(!strcmp(cmd,"RENAME")) {
        if(!json_id(cJSON_GetObjectItemCaseSensitive(args,"id"),&id)) return BAD_REQUEST;
        const cJSON *name=cJSON_GetObjectItemCaseSensitive(args,"name");
        if(!cJSON_IsString(name) || !resource_valid_name(name->valuestring)) return BAD_REQUEST;
        Resource target; r=resource_get(id,&target); if(r!=RESULT_OK) return r;
        if(target.parent_id==0) return FORBIDDEN;
        r=acl_can(c->user_id,id,ACTION_RENAME); if(r!=RESULT_OK) return r;
        r=acl_can(c->user_id,target.parent_id,ACTION_CREATE); if(r!=RESULT_OK) return r;
        if(lock_busy_tree(id) || reservation_busy_tree(id)) return BUSY;
        if(strcmp(target.name,name->valuestring)) {
            int client=(int)(c-clients);
            r=resource_reserve_name(target.parent_id,name->valuestring,client);
            if(r!=RESULT_OK) return r;
            r=resource_rename(id,name->valuestring);
            reservation_release(target.parent_id,name->valuestring,client);
            if(r!=RESULT_OK) return r;
        }
        *data=cJSON_CreateObject(); if(!*data) return INTERNAL_ERROR;
        if(!cJSON_AddNumberToObject(*data,"id",(double)id) || !cJSON_AddStringToObject(*data,"name",name->valuestring)) return INTERNAL_ERROR;
        return RESULT_OK;
    }
    return BAD_REQUEST;
}

/*
 * Chức năng: tìm escape NUL trong payload JSON trước khi cJSON decode.
 * Đầu vào: text gồm length byte thuộc caller.
 * Đầu ra: 1 nếu có \\u0000, 0 nếu không; không sửa text.
 * cJSON lưu chuỗi C không kèm độ dài, nên NUL bên trong field không an toàn.
 */
static int has_nul_escape(const char *text, size_t length) {
    for (size_t i = 0; i + 5 < length; ++i) {
        if (text[i] == '\\' &&
            tolower((unsigned char)text[i + 1]) == 'u' &&
            text[i + 2] == '0' && text[i + 3] == '0' &&
            text[i + 4] == '0' && text[i + 5] == '0') {
            return 1;
        }
    }
    return 0;
}

/*
 * Chức năng: tạo JSON RESPONSE và xếp frame vào send queue của client.
 * Đầu vào: c là client, r là mã kết quả; hàm nhận ownership của data.
 * Đầu ra: 0 nếu queue đã copy response, -1 nếu cấp phát/queue lỗi.
 * Hàm không gửi trực tiếp; data và JSON tạm đều được giải phóng.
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

/*
 * Chức năng: xử lý PING và các lệnh auth/profile đã hỗ trợ.
 * Đầu vào: c là session socket, cmd/args mượn từ cây JSON;
 * data là nơi trả object thành công và chuyển ownership cho caller.
 * Đầu ra: Result; LOGIN/LOGOUT thành công thay đổi trạng thái c.
 * Lệnh chưa có handler trả BAD_REQUEST, không gọi API chưa implement.
 */
static Result dispatch_auth(Client *c, const char *cmd, const cJSON *args,
                            cJSON **data) {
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
            result = auth_register(user->valuestring, password->valuestring,
                                   &profile);
        } else {
            result = auth_login(user->valuestring, password->valuestring,
                                &profile);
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
        }
        return RESULT_OK;
    }

    if (strcmp(cmd, "LOGOUT") != 0 &&
        strcmp(cmd, "GET_PROFILE") != 0 &&
        strcmp(cmd, "UPDATE_PROFILE") != 0) {
        return BAD_REQUEST;
    }
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    if (strcmp(cmd, "LOGOUT") == 0) {
        lock_release_client((int)(c-clients));
        c->authenticated = 0;
        c->user_id = 0;
        c->cwd_id = 0;
        return RESULT_OK;
    }

    Profile profile;
    Result result;
    if (strcmp(cmd, "GET_PROFILE") == 0) {
        result = auth_profile(c->user_id, &profile);
    } else {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(args,
                                                              "display_name");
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

/*
 * Chức năng: nhận một frame đã parse, thực hiện lệnh và enqueue RESPONSE.
 * Đầu vào: c là client, f mượn payload từ recv buffer còn hiệu lực.
 * Đầu ra: 0 khi response đã copy; -1 nếu frame sai chiều hoặc queue lỗi.
 * Cây JSON tạm được xóa trước khi trả; không giữ con trỏ vào recv buffer.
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

    if (json != NULL && !has_nul_escape(text, f->len) &&
        end == text + f->len && cJSON_IsObject(json)) {
        const cJSON *cmd = cJSON_GetObjectItemCaseSensitive(json, "cmd");
        const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");
        if (cJSON_IsString(cmd) && cJSON_IsObject(args)) {
            if (!strcmp(cmd->valuestring,"LIST") || !strcmp(cmd->valuestring,"CWD") ||
                !strcmp(cmd->valuestring,"MKDIR") || !strcmp(cmd->valuestring,"RENAME"))
                result=dispatch_resource(c,cmd->valuestring,args,&data);
            else result = dispatch_auth(c, cmd->valuestring, args, &data);
        }
    }
    cJSON_Delete(json);
    return respond(c, result, data);
}
