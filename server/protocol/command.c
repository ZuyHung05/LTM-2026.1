/*
 * Trung tâm điều phối lệnh. Muốn hiểu server làm gì với một lệnh, bắt đầu từ command_dispatch():
 *
 *   frame -> parse JSON {cmd, args} -> run_command() gọi handle_xxx() -> ghi audit -> RESPONSE
 */
#include "command.h"
#include "../auth/auth.h"
#include "../copy/copy.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../resources/resource.h"
#include "../resources/search.h"
#include "../transfer/manifest.h"
#include "../transfer/transfer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==================== 1. Đọc tham số ==================== */

/**
 * @brief Đọc một số nguyên dương trong `args`.
 *
 * @param[in]  args  Object JSON tham số.
 * @param[in]  key   Tên trường cần đọc.
 * @param[out] out   Nhận giá trị khi hợp lệ.
 * @return 1 nếu hợp lệ; 0 nếu thiếu, không phải số, nhỏ hơn 1 hoặc có phần thập phân.
 */
int json_id(const cJSON *args, const char *key, int64_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, key);
    if (!cJSON_IsNumber(item) || item->valuedouble < 1) {
        return 0;
    }
    /* cJSON lưu mọi số dạng double. Ép sang số nguyên rồi so lại để loại số lẻ như 2.5. */
    int64_t value = (int64_t)item->valuedouble;
    if ((double)value != item->valuedouble) {
        return 0;
    }
    *out = value;
    return 1;
}

/**
 * @brief Đọc số nguyên dương không bắt buộc, ví dụ `parent_id` của MKDIR.
 *
 * @param[in]  args      Object JSON tham số.
 * @param[in]  key       Tên trường cần đọc.
 * @param[in]  fallback  Giá trị dùng khi client không gửi trường này.
 * @param[out] out       Nhận giá trị kết quả.
 * @return 1 nếu dùng được; 0 nếu client có gửi nhưng sai định dạng.
 */
int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out) {
    if (cJSON_GetObjectItemCaseSensitive(args, key) == NULL) {
        *out = fallback;
        return 1;
    }
    return json_id(args, key, out); /* Có trường `key` -> kiểm tra phải là số nguyên >= 1. */
}

/**
 * @brief Đọc một chuỗi trong `args`.
 *
 * @param[in] args  Object JSON tham số.
 * @param[in] key   Tên trường cần đọc.
 * @return Chuỗi mượn từ cây JSON (không được free); NULL nếu thiếu hoặc không phải chuỗi.
 */
const char *json_text(const cJSON *args, const char *key) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, key));
}

/**
 * @brief Đọc tham số phân trang chung của LIST và SEARCH. Không gửi `limit` thì lấy 20 mục.
 *
 * @param[in]  args       Object JSON tham số.
 * @param[in]  max_limit  Số mục tối đa cho phép trong một trang.
 * @param[out] limit      Nhận số mục của trang.
 * @param[out] after_id   Nhận ID cuối của trang trước; 0 nghĩa là trang đầu.
 * @return 1 nếu hợp lệ; 0 nếu sai.
 */
int page_args(const cJSON *args, int max_limit, int *limit, int64_t *after_id) {
    int64_t n = 0;
    if (!optional_id(args, "limit", 20, &n) || n > max_limit) { /* Đọc limit (mặc định 20), không vượt max_limit. */
        return 0;
    }
    *limit = (int)n;

    /* after_id = 0 là hợp lệ (trang đầu) nên phải xét riêng, vì json_id chỉ nhận số từ 1. */
    const cJSON *after = cJSON_GetObjectItemCaseSensitive(args, "after_id");
    if (cJSON_IsNumber(after) && after->valuedouble == 0) {
        *after_id = 0;
        return 1;
    }
    return optional_id(args, "after_id", 0, after_id); /* Đọc con trỏ trang sau (mặc định 0). */
}

/**
 * @brief Ghi `next_after_id` để client biết xin trang sau từ đâu.
 *
 * @param[in,out] data  Object JSON kết quả.
 * @param[in]     next  ID cuối cùng đã xét; 0 nếu không còn trang sau (ghi null).
 */
void add_next_cursor(cJSON *data, int64_t next) {
    if (next > 0) {
        cJSON_AddNumberToObject(data, "next_after_id", (double)next);
    } else {
        cJSON_AddNullToObject(data, "next_after_id");
    }
}

/* ==================== 2. Trả lời và ghi nhật ký ==================== */

/**
 * @brief Đổi mã kết quả nội bộ thành chuỗi `code` gửi cho client.
 *
 * @param[in] r  Mã kết quả.
 * @return Chuỗi hằng, không cần giải phóng.
 */
static const char *result_name(Result r) {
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
 * @brief Ghi một dòng nhật ký vào bảng `audit_logs`.
 *
 * Lỗi ghi nhật ký chỉ in ra stderr, không làm hỏng lệnh vừa chạy.
 * Không bao giờ đưa mật khẩu hay nội dung file vào `detail`.
 *
 * @param[in] user_id      Người thực hiện; <= 0 nếu chưa đăng nhập.
 * @param[in] action       Tên thao tác, ví dụ "MKDIR".
 * @param[in] resource_id  Tài nguyên liên quan; <= 0 nếu không có.
 * @param[in] result       Kết quả của thao tác.
 * @param[in] detail       Ghi chú thêm, có thể NULL.
 * @return RESULT_OK nếu đã ghi; mã lỗi nếu SQLite lỗi.
 */
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, Result result,
                 const char *detail) {
    Result r = IO_ERROR;
    sqlite3_stmt *stmt = db_prepare("INSERT INTO audit_logs(user_id, action, resource_id, result, " /* Biên dịch câu SQL INSERT. */
                                    "detail) VALUES(?, ?, ?, ?, ?)");
    if (stmt != NULL) {
        /* Dấu ? nào không bind thì SQLite tự hiểu là NULL. */
        if (user_id > 0) sqlite3_bind_int64(stmt, 1, user_id);                               /* Gán user_id vào `?` thứ 1. */
        sqlite3_bind_text(stmt, 2, action, -1, SQLITE_TRANSIENT);                            /* Gán tên hành động vào `?` thứ 2. */
        if (resource_id > 0) sqlite3_bind_int64(stmt, 3, resource_id);                       /* Gán resource_id vào `?` thứ 3. */
        sqlite3_bind_text(stmt, 4, result_name(result), -1, SQLITE_TRANSIENT);               /* Gán mã kết quả vào `?` thứ 4. */
        if (detail != NULL) sqlite3_bind_text(stmt, 5, detail, -1, SQLITE_TRANSIENT);        /* Gán ghi chú thêm vào `?` thứ 5. */
        r = db_finish_write(stmt); /* Thực thi câu ghi SQLite và tự finalize statement. */
    }
    if (r != RESULT_OK) {
        fprintf(stderr, "Audit failed: action=%s code=%s\n", action, result_name(result));
    }
    return r;
}

/**
 * @brief Đóng gói kết quả thành JSON rồi xếp frame RESPONSE vào hàng đợi gửi.
 *
 * Thành công: `{"ok":true, "code":"OK", "data":{...}}`.
 * Thất bại:   `{"ok":false, "code":"FORBIDDEN", "message":"FORBIDDEN"}`.
 *
 * @param[in,out] c     Kết nối nhận câu trả lời.
 * @param[in]     r     Kết quả của lệnh.
 * @param[in]     data  Dữ liệu trả về, có thể NULL. Hàm nhận luôn quyền sở hữu và tự giải phóng.
 * @return 0 nếu xếp được; -1 nếu hết bộ nhớ hoặc hàng đợi gửi thiếu chỗ (phải đóng kết nối).
 */
int command_respond(Client *c, Result r, cJSON *data) {
    /* 1. Dựng cây JSON. */
    cJSON *body = cJSON_CreateObject();
    cJSON_AddBoolToObject(body, "ok", r == RESULT_OK);
    cJSON_AddStringToObject(body, "code", result_name(r));
    if (r == RESULT_OK) {
        if (data == NULL) data = cJSON_CreateObject();
        cJSON_AddItemToObject(body, "data", data); /* data thành con của body. */
    } else {
        cJSON_Delete(data); /* Lệnh lỗi thì bỏ dữ liệu dở dang. */
        cJSON_AddStringToObject(body, "message", result_name(r));
    }

    /* 2. Đổi cây JSON thành chuỗi; xóa body là xóa luôn data. */
    char *json = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json == NULL) {
        return -1;
    }

    /* 3. Xếp vào hàng đợi. Frame JSON tối đa 16 KiB, dài hơn thì báo client xin ít mục lại. */
    const char *text = json;
    if (strlen(json) > CONTROL_MAX) {
        text = "{\"ok\":false,\"code\":\"TOO_LARGE\",\"message\":\"Giảm limit và thử lại\"}";
    }
    int rc = frame_enqueue(c, RESPONSE, text, (uint32_t)strlen(text)); /* Đóng gói 5B header + JSON RESPONSE vào send_buf. */
    free(json);
    return rc;
}

/**
 * @brief Kết thúc một việc kéo dài qua nhiều lượt `select()`: ghi audit rồi trả lời client.
 *
 * @param[in,out] c       Kết nối thực hiện việc đó.
 * @param[in]     action  "COPY", "UPLOAD" hoặc "DOWNLOAD".
 * @param[in]     r       Kết quả cuối cùng.
 * @param[in]     id      Tài nguyên mới tạo hoặc liên quan; 0 nếu không có.
 * @return 0 nếu xếp được RESPONSE; -1 nếu phải đóng kết nối.
 */
int command_finish(Client *c, const char *action, Result r, int64_t id) {
    audit_log(c->user_id, action, id, r, NULL); /* Ghi 1 dòng nhật ký vào bảng audit_logs. */
    cJSON *data = NULL;
    if (r == RESULT_OK) {
        data = cJSON_CreateObject();
        cJSON_AddNumberToObject(data, "id", (double)id);
    }
    return command_respond(c, r, data); /* Đóng gói JSON kết quả và xếp frame RESPONSE vào send_buf. */
}

/* ==================== 3. Điều phối lệnh ==================== */

/**
 * @brief Gọi đúng hàm `handle_xxx` theo tên lệnh.
 *
 * Mỗi handler tự kiểm tra đăng nhập.
 *
 * @param[in,out] c       Kết nối gửi lệnh.
 * @param[in]     cmd     Tên lệnh.
 * @param[in]     args    Tham số của lệnh.
 * @param[out]    data    Nhận dữ liệu trả về (người gọi sở hữu).
 * @param[out]    action  Nhận tên ghi vào audit; lệnh lạ được ghi là "UNKNOWN_COMMAND".
 * @return Kết quả của handler; BAD_REQUEST nếu không có lệnh này.
 */
static Result run_command(Client *c, const char *cmd, const cJSON *args, cJSON **data,
                          const char **action) {
    *action = cmd;
    if (strcmp(cmd, "PING") == 0) {
        *data = cJSON_CreateObject();
        cJSON_AddStringToObject(*data, "message", "PONG");
        return RESULT_OK;
    }

    /* Tài khoản: auth/auth.c */
    if (strcmp(cmd, "REGISTER") == 0) return handle_register(c, args, data);              /* Tạo tài khoản mới + thư mục gốc. */
    if (strcmp(cmd, "LOGIN") == 0) return handle_login(c, args, data);                    /* Xác thực mật khẩu và mở phiên. */
    if (strcmp(cmd, "LOGOUT") == 0) return handle_logout(c);                              /* Hủy truyền dở và xóa phiên hiện tại. */
    if (strcmp(cmd, "GET_PROFILE") == 0) return handle_get_profile(c, data);              /* Lấy thông tin user đang đăng nhập. */
    if (strcmp(cmd, "UPDATE_PROFILE") == 0) return handle_update_profile(c, args, data);  /* Đổi tên hiển thị của user. */
    if (strcmp(cmd, "CHANGE_PASSWORD") == 0) return handle_change_password(c, args);      /* Kiểm mật khẩu cũ và cập nhật hash mới. */

    /* File và thư mục: resources/resource.c, copy/copy.c */
    if (strcmp(cmd, "CWD") == 0) return handle_cwd(c, args, data);        /* Đổi thư mục làm việc hiện tại của phiên. */
    if (strcmp(cmd, "LIST") == 0) return handle_list(c, args, data);      /* Liệt kê con trong thư mục (có phân trang). */
    if (strcmp(cmd, "MKDIR") == 0) return handle_mkdir(c, args, data);    /* Tạo thư mục con mới. */
    if (strcmp(cmd, "RENAME") == 0) return handle_rename(c, args, data);  /* Đổi tên file hoặc thư mục. */
    if (strcmp(cmd, "DELETE") == 0) return handle_delete(c, args, data);  /* Xóa file hoặc đệ quy cả cây thư mục. */
    if (strcmp(cmd, "MOVE") == 0) return handle_move(c, args, data);      /* Di chuyển file/thư mục sang cha khác. */
    if (strcmp(cmd, "COPY") == 0) return handle_copy(c, args);            /* Khởi tạo job copy không chặn (chạy qua select). */

    /* Tìm kiếm: resources/search.c */
    if (strcmp(cmd, "SEARCH") == 0) return handle_search(c, args, data);            /* Tìm theo tên trong các mục user có quyền đọc. */
    if (strcmp(cmd, "LIST_SHARED") == 0) return handle_list_shared(c, args, data);  /* Liệt kê mục người khác chia sẻ cho mình. */
    if (strcmp(cmd, "LIST_PUBLIC") == 0) return handle_list_public(c, args, data);  /* Liệt kê mục công khai (PUBLIC). */

    /* Phân quyền: permissions/acl.c */
    if (strcmp(cmd, "GET_ACL") == 0) return handle_get_acl(c, args, data);                /* Xem visibility và danh sách quyền chia sẻ. */
    if (strcmp(cmd, "SET_VISIBILITY") == 0) return handle_set_visibility(c, args, data);  /* Đổi PRIVATE / PUBLIC (có thể đệ quy). */
    if (strcmp(cmd, "GRANT") == 0) return handle_grant(c, args, data);                    /* Cấp quyền r/w/x cho user khác. */
    if (strcmp(cmd, "REVOKE") == 0) return handle_revoke(c, args, data);                  /* Thu hồi quyền chia sẻ của user khác. */

    /* Truyền file: transfer/transfer.c. Truyền thư mục: transfer/manifest.c */
    if (strcmp(cmd, "UPLOAD_BEGIN") == 0) return handle_upload_begin(c, args, data);      /* Kiểm quyền, giữ tên, mở file tạm sẵn sàng upload. */
    if (strcmp(cmd, "DOWNLOAD_BEGIN") == 0) return handle_download_begin(c, args, data);  /* Kiểm quyền đọc, giữ LOCK_READ và mở blob tải về. */
    if (strcmp(cmd, "CANCEL") == 0) return handle_cancel(c);                              /* Hủy lượt upload/download đang chạy. */
    if (strcmp(cmd, "MANIFEST_PAGE") == 0) return handle_manifest_page(c, args, data);    /* Tạo sẵn cây thư mục theo từng trang khi upload folder. */
    if (strcmp(cmd, "GET_MANIFEST") == 0) return handle_get_manifest(c, args, data);      /* Xuất danh sách DFS cây thư mục để download folder. */

    *action = "UNKNOWN_COMMAND";
    return BAD_REQUEST;
}

/**
 * @brief Chạy một lệnh đã kiểm tra khung JSON, ghi audit rồi trả lời.
 *
 * @param[in,out] c     Kết nối gửi lệnh.
 * @param[in]     cmd   Tên lệnh.
 * @param[in]     args  Tham số của lệnh.
 * @return 0 nếu giữ kết nối; -1 nếu phải đóng.
 */
static int execute(Client *c, const char *cmd, const cJSON *args) {
    /* 1. Lưu trước người gọi và ID tài nguyên để ghi audit, vì LOGOUT sẽ xóa c->user_id. */
    int64_t user_id = c->user_id;
    int64_t resource_id = 0;
    json_id(args, "id", &resource_id); /* Trích args.id nếu lệnh có tác động lên tài nguyên. */

    /* 2. Chạy lệnh. */
    cJSON *data = NULL;
    const char *action = NULL;
    Result r = run_command(c, cmd, args, &data, &action); /* Rẽ nhánh gọi đúng hàm handle_xxx theo tên lệnh. */

    /* COPY mới chỉ bắt đầu; vòng select() chạy tiếp và sẽ trả lời khi copy xong. */
    if (c->copy_job != NULL) {
        return 0;
    }

    /* 3. Vài lệnh chỉ biết ID sau khi chạy xong: LOGIN, REGISTER và MKDIR. */
    if (user_id == 0) {
        user_id = c->user_id;
    }
    if (r == RESULT_OK && strcmp(cmd, "REGISTER") == 0) {
        json_id(data, "id", &user_id);          /* Lấy user_id vừa tạo để ghi audit. */
        json_id(data, "root_id", &resource_id); /* Lấy ID thư mục gốc vừa tạo. */
    }
    if (r == RESULT_OK && strcmp(cmd, "MKDIR") == 0) {
        json_id(data, "id", &resource_id); /* Lấy ID thư mục mới tạo. */
    }

    /* 4. Ghi audit (trừ PING) rồi trả lời. */
    if (strcmp(cmd, "PING") != 0) {
        audit_log(user_id, action, resource_id, r, NULL); /* Lưu nhật ký thao tác vào SQLite. */
    }
    return command_respond(c, r, data); /* Đóng gói JSON kết quả và xếp frame RESPONSE vào send_buf. */
}

/**
 * @brief Xử lý một frame vừa nhận đủ từ client.
 *
 * @param[in,out] c  Kết nối gửi frame.
 * @param[in]     f  Frame; `f->payload` trỏ thẳng vào `c->recv_buf`, chỉ dùng trong hàm này.
 * @return 0 nếu giữ kết nối; -1 nếu phải đóng.
 */
int command_dispatch(Client *c, const Frame *f) {
    /* 1. Dữ liệu file thì giao cho phần upload. Client không được phép gửi RESPONSE. */
    if (f->type == RESPONSE) {
        return -1;
    }
    if (f->type == FILE_DATA || f->type == FILE_END) {
        return transfer_on_frame(c, f); /* Lưu khúc upload vào file tạm hoặc chốt SHA-256 khi FILE_END. */
    }

    /* 2. Còn lại là REQUEST: phải có dạng {"cmd": chuỗi, "args": object}. */
    cJSON *json = cJSON_ParseWithLength((const char *)f->payload, f->len);
    const char *cmd = json_text(json, "cmd"); /* Lấy tên lệnh dạng chuỗi (NULL nếu thiếu/sai kiểu). */
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(json, "args");

    Result error = RESULT_OK;
    if (cmd == NULL || !cJSON_IsObject(args)) {
        error = BAD_REQUEST;
    } else if (c->transfer != NULL && strcmp(cmd, "LOGOUT") != 0 && strcmp(cmd, "CANCEL") != 0) {
        error = INVALID_STATE; /* Đang truyền file thì chỉ nhận CANCEL và LOGOUT. */
    }

    /* 3. Lệnh sai thì từ chối, đúng thì chạy. */
    int rc;
    if (error != RESULT_OK) {
        audit_log(c->user_id, "INVALID_REQUEST", 0, error, NULL); /* Ghi nhật ký request lỗi. */
        rc = command_respond(c, error, NULL);                     /* Xếp RESPONSE báo lỗi về client. */
    } else {
        rc = execute(c, cmd, args); /* Chạy handler tương ứng, ghi audit và xếp RESPONSE. */
    }
    cJSON_Delete(json);
    return rc;
}
