#include "command.h"
#include "json_args.h"
#include "../auth/auth_handlers.h"
#include "../net/stream.h"
#include "../permissions/acl_handlers.h"
#include "../resources/resource_handlers.h"
#include "../resources/search_handlers.h"
#include "../transfer/manifest.h"
#include "../transfer/transfer.h"
#include "../utils/audit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Đổi mã `Result` nội bộ thành chuỗi `code` chuẩn gửi trong JSON RESPONSE.
 *
 * @param[in] r  Mã kết quả nội bộ.
 * @return Chuỗi hằng tĩnh tương ứng với mã lỗi (không cần giải phóng).
 */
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

/**
 * @brief Ghi 1 dòng nhật ký kiểm toán; lỗi ghi log được in stderr và không đảo kết quả nghiệp vụ.
 *
 * @param[in] actor        ID người dùng thực hiện (<= 0 lưu NULL).
 * @param[in] action       Tên thao tác ghi log.
 * @param[in] resource_id  ID tài nguyên liên quan (<= 0 lưu NULL).
 * @param[in] result       Mã kết quả nghiệp vụ.
 * @param[in] detail       Chi tiết bổ sung an toàn (có thể NULL).
 */
static void record_audit(int64_t actor, const char *action, int64_t resource_id,
                         Result result, const char *detail) {
    if (audit_log(actor, action, resource_id, code_name(result), detail) != RESULT_OK) {
        fprintf(stderr, "Audit failed: action=%s code=%s\n", action, code_name(result));
    }
}

/**
 * @brief Đóng gói JSON RESPONSE kèm thông điệp tùy chọn và xếp frame vào `c->send_buf`.
 *
 * Hàm tiếp nhận quyền sở hữu `data` và tự giải phóng nếu báo lỗi hoặc hết bộ nhớ.
 *
 * @param[in,out] c        Kết nối client nhận phản hồi.
 * @param[in]     r        Mã kết quả xử lý.
 * @param[in]     data     Object JSON dữ liệu thành công (có thể NULL; hàm nhận ownership).
 * @param[in]     message  Thông điệp lỗi tùy chỉnh (NULL sẽ dùng tên mã lỗi).
 * @return 0 nếu xếp frame thành công; -1 nếu lỗi cấp phát hoặc hàng đợi gửi không đủ chỗ.
 */
static int respond_detail(Client *c, Result r, cJSON *data, const char *message) {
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
        cJSON_AddStringToObject(body, "message", message ? message : code);
    }

    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json == NULL) {
        return -1;
    }

    if (strlen(json) > CONTROL_MAX) {
        free(json);
        if (r == RESULT_OK) {
            return respond_detail(c, TOO_LARGE, NULL, "Giảm limit và thử lại");
        }
        return -1;
    }

    int rc = frame_enqueue(c, RESPONSE, json, (uint32_t)strlen(json));
    free(json);
    return rc;
}

/**
 * @brief Đóng gói và xếp frame JSON RESPONSE chuẩn (dùng tên mã lỗi làm `message`).
 *
 * @param[in,out] c     Kết nối client nhận phản hồi.
 * @param[in]     r     Mã kết quả xử lý.
 * @param[in]     data  Object JSON dữ liệu trả về (có thể NULL; hàm nhận ownership).
 * @return 0 nếu thành công; -1 nếu lỗi bộ nhớ hoặc hàng đợi gửi đầy.
 */
int command_respond(Client *c, Result r, cJSON *data) {
    return respond_detail(c, r, data, NULL);
}

/**
 * @brief Xử lý lệnh PING kiểm tra kết nối (không yêu cầu đăng nhập).
 *
 * @param[out] data  Nhận `{message:"PONG"}` (caller giải phóng).
 * @return RESULT_OK.
 */
static Result handle_ping(cJSON **data) {
    *data = cJSON_CreateObject();
    cJSON_AddStringToObject(*data, "message", "PONG");
    return RESULT_OK;
}

/**
 * @brief Rẽ nhánh tên lệnh control tới đúng hàm `handle_*` tương ứng.
 *
 * Mỗi handler tự kiểm tra đăng nhập để lệnh không tồn tại vẫn trả `BAD_REQUEST`
 * ngay cả khi client chưa đăng nhập.
 *
 * @param[in,out] c       Kết nối client gửi lệnh.
 * @param[in]     cmd     Tên lệnh trích từ JSON request.
 * @param[in]     args    Object JSON tham số lệnh.
 * @param[out]    data    Con trỏ nhận object JSON kết quả (caller sở hữu).
 * @param[out]    action  Nhận tên hành động chuẩn để ghi audit (`cmd` hoặc `"UNKNOWN_COMMAND"`).
 * @return Mã `Result` của handler tương ứng, hoặc `BAD_REQUEST` nếu lệnh chưa hỗ trợ.
 */
static Result run_command(Client *c, const char *cmd, const cJSON *args, cJSON **data,
                          const char **action) {
    *action = cmd;
    if (strcmp(cmd, "PING") == 0) return handle_ping(data);
    if (strcmp(cmd, "REGISTER") == 0) return handle_register(c, args, data);
    if (strcmp(cmd, "LOGIN") == 0) return handle_login(c, args, data);
    if (strcmp(cmd, "LOGOUT") == 0) return handle_logout(c, args, data);
    if (strcmp(cmd, "GET_PROFILE") == 0) return handle_get_profile(c, args, data);
    if (strcmp(cmd, "UPDATE_PROFILE") == 0) return handle_update_profile(c, args, data);
    if (strcmp(cmd, "CHANGE_PASSWORD") == 0) return handle_change_password(c, args, data);
    if (strcmp(cmd, "CWD") == 0) return handle_cwd(c, args, data);
    if (strcmp(cmd, "LIST") == 0) return handle_list(c, args, data);
    if (strcmp(cmd, "MKDIR") == 0) return handle_mkdir(c, args, data);
    if (strcmp(cmd, "RENAME") == 0) return handle_rename(c, args, data);
    if (strcmp(cmd, "DELETE") == 0) return handle_delete(c, args, data);
    if (strcmp(cmd, "MOVE") == 0) return handle_move(c, args, data);
    if (strcmp(cmd, "COPY") == 0) return handle_copy(c, args, data);
    if (strcmp(cmd, "SEARCH") == 0) return handle_search(c, args, data);
    if (strcmp(cmd, "LIST_SHARED") == 0) return handle_list_shared(c, args, data);
    if (strcmp(cmd, "LIST_PUBLIC") == 0) return handle_list_public(c, args, data);
    if (strcmp(cmd, "GET_ACL") == 0) return handle_get_acl(c, args, data);
    if (strcmp(cmd, "SET_VISIBILITY") == 0) return handle_set_visibility(c, args, data);
    if (strcmp(cmd, "GRANT") == 0) return handle_grant(c, args, data);
    if (strcmp(cmd, "REVOKE") == 0) return handle_revoke(c, args, data);
    if (strcmp(cmd, "UPLOAD_BEGIN") == 0) return handle_upload_begin(c, args, data);
    if (strcmp(cmd, "DOWNLOAD_BEGIN") == 0) return handle_download_begin(c, args, data);
    if (strcmp(cmd, "CANCEL") == 0) return handle_cancel(c, args, data);
    if (strcmp(cmd, "MANIFEST_PAGE") == 0) return handle_manifest_page(c, args, data);
    if (strcmp(cmd, "GET_MANIFEST") == 0) return handle_get_manifest(c, args, data);
    *action = "UNKNOWN_COMMAND";
    return BAD_REQUEST;
}

/**
 * @brief Nhận 1 frame TLP, parse JSON, chạy handler tương ứng, ghi audit và xếp RESPONSE.
 *
 * @param[in,out] c  Kết nối client gửi frame.
 * @param[in]     f  Frame TLP mượn từ `c->recv_buf`.
 * @return 0 nếu xử lý xong và giữ socket; -1 nếu phải đóng kết nối.
 */
int command_dispatch(Client *c, const Frame *f) {
    /* 1. Kiểm tra chiều và loại frame (DATA/END bàn giao thẳng cho transfer). */
    if (f->type == RESPONSE) {
        return -1;
    }
    if (f->type == FILE_DATA || f->type == FILE_END) {
        return transfer_on_frame(c, f);
    }

    /* 2. Copy payload thêm '\0' rồi parse JSON request {cmd, args}. */
    char text[CONTROL_MAX + 1];
    memcpy(text, f->payload, f->len);
    text[f->len] = '\0';

    cJSON *json = cJSON_Parse(text);
    if (!cJSON_IsObject(json)) {
        cJSON_Delete(json);
        record_audit(c->user_id, "INVALID_REQUEST", 0, BAD_REQUEST, NULL);
        return command_respond(c, BAD_REQUEST, NULL);
    }

    const cJSON *cmd_item = cJSON_GetObjectItemCaseSensitive(json, "cmd");
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");
    if (!cJSON_IsString(cmd_item) || !cJSON_IsObject(args)) {
        cJSON_Delete(json);
        record_audit(c->user_id, "INVALID_REQUEST", 0, BAD_REQUEST, NULL);
        return command_respond(c, BAD_REQUEST, NULL);
    }

    /* 3. Đang truyền file thì chỉ nhận CANCEL và LOGOUT. */
    const char *cmd = cmd_item->valuestring;
    if (c->transfer != NULL && strcmp(cmd, "LOGOUT") != 0 &&
        strcmp(cmd, "CANCEL") != 0) {
        record_audit(c->user_id, "INVALID_REQUEST", 0, INVALID_STATE, NULL);
        cJSON_Delete(json);
        return command_respond(c, INVALID_STATE, NULL);
    }

    /* 4. Chụp actor/resource trước khi chạy handler (LOGOUT sẽ xóa c->user_id). */
    int64_t actor = c->user_id;
    int64_t res_id = 0;
    json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &res_id);

    cJSON *data = NULL;
    const char *action = NULL;
    Result r = run_command(c, cmd, args, &data, &action);

    /* COPY chạy nhiều lượt trong event loop nên chưa ghi audit hay trả RESPONSE ngay. */
    if (strcmp(cmd, "COPY") == 0 && r == RESULT_OK && c->copy_job != NULL) {
        c->copy_source_id = res_id;
        cJSON_Delete(json);
        return 0;
    }

    /* 5. Ghi audit_log cho mọi lệnh trừ PING. */
    if (actor == 0 && c->user_id > 0) {
        actor = c->user_id;
    }
    if (strcmp(cmd, "MKDIR") == 0 && r == RESULT_OK) {
        json_id(cJSON_GetObjectItemCaseSensitive(data, "id"), &res_id);
    }
    if (strcmp(cmd, "REGISTER") == 0 && r == RESULT_OK && data != NULL) {
        json_id(cJSON_GetObjectItemCaseSensitive(data, "id"), &actor);
        json_id(cJSON_GetObjectItemCaseSensitive(data, "root_id"), &res_id);
    }
    if (strcmp(cmd, "PING") != 0) {
        record_audit(actor, action, res_id, r, NULL);
    }

    /* 6. Trả RESPONSE. */
    cJSON_Delete(json);
    return command_respond(c, r, data);
}

/**
 * @brief Ghi nhật ký audit cho thao tác kết thúc sau nhiều lượt `select()` (COPY, UPLOAD, DOWNLOAD).
 *
 * @param[in] c            Kết nối client thực hiện thao tác.
 * @param[in] action       Tên thao tác (`"COPY"`, `"UPLOAD"`, `"DOWNLOAD"`).
 * @param[in] resource_id  ID tài nguyên liên quan (0 để lưu SQL NULL).
 * @param[in] result       Mã kết quả cuối cùng của thao tác.
 */
void command_audit(Client *c, const char *action, int64_t resource_id, Result result) {
    record_audit(c->user_id, action, resource_id, result, NULL);
}

/**
 * @brief Ghi audit và gửi RESPONSE cuối cho COPY, UPLOAD hoặc DOWNLOAD bị lỗi.
 *
 * @param[in,out] c       Kết nối client nhận RESPONSE cuối.
 * @param[in]     action  Tên thao tác ghi audit (`"COPY"`, `"UPLOAD"`, `"DOWNLOAD"`).
 * @param[in]     result  Mã kết quả cuối cùng.
 * @param[in]     id      ID tài nguyên tạo ra hoặc liên quan; 0 nếu không có.
 * @return 0 nếu xếp RESPONSE thành công; -1 nếu lỗi bộ nhớ hoặc hàng đợi gửi đầy.
 */
int command_transfer_finished(Client *c, const char *action, Result result, int64_t id) {
    command_audit(c, action, id, result);
    cJSON *data = NULL;
    if (result == RESULT_OK) {
        data = cJSON_CreateObject();
        cJSON_AddNumberToObject(data, "id", (double)id);
    }
    return command_respond(c, result, data);
}

/**
 * @brief Kết thúc lệnh COPY: thành công thì ghi audit/trả ID bản mới, lỗi thì ghi audit ID nguồn.
 *
 * @param[in,out] c           Kết nối client sở hữu lệnh COPY.
 * @param[in]     result      Mã kết quả cuối cùng của job COPY.
 * @param[in]     created_id  ID tài nguyên mới tạo (dùng khi `result == RESULT_OK`).
 * @return 0 nếu xếp RESPONSE thành công; -1 nếu phải đóng kết nối.
 */
int command_copy_finished(Client *c, Result result, int64_t created_id) {
    int64_t id = (result == RESULT_OK) ? created_id : c->copy_source_id;
    c->copy_source_id = 0;
    return command_transfer_finished(c, "COPY", result, id);
}
