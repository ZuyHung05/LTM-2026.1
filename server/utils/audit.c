#include "audit.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <stddef.h>

/**
 * @brief Ghi 1 dòng nhật ký thao tác vào bảng `audit_logs` trong SQLite.
 *        Tuyệt đối không ghi mật khẩu hay payload JSON; các ID <= 0 được lưu là SQL NULL.
 *
 * [Caller]:
 * - command_dispatch() trong server/protocol/command.c gọi sau mỗi lệnh hợp lệ (trừ PING).
 * - command_copy_finished() trong server/protocol/command.c gọi khi lệnh COPY hoàn tất hoặc lỗi.
 * - client_remove() trong server/net/client.c gọi nếu client rớt mạng giữa lúc đang chạy COPY.
 *
 * @param[in] user_id     ID người thực hiện (<= 0 nghĩa là chưa xác định -> lưu NULL).
 * @param[in] action      Tên lệnh cố định ("LOGIN", "MKDIR", "DELETE", "MOVE", "COPY"...).
 * @param[in] resource_id ID tài nguyên liên quan (<= 0 -> lưu NULL).
 * @param[in] result      Chuỗi mã kết quả ("OK", "FORBIDDEN", "BUSY", "CONFLICT"...).
 * @param[in] detail      Ghi chú bổ sung ("CLEANUP_PENDING", "DISCONNECTED") hoặc NULL.
 * @return RESULT_OK nếu INSERT thành công, BAD_REQUEST nếu thiếu tham số, IO_ERROR nếu SQLite lỗi.
 */
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, const char *result,
                 const char *detail) {
    if (action == NULL || result == NULL) {
        return BAD_REQUEST;
    }

    /* Bước 1: Biên dịch câu INSERT vào bảng `audit_logs` (cột `created_at` tự điền CURRENT_TIMESTAMP). */
    const char *sql =
        "INSERT INTO audit_logs(user_id, action, resource_id, result, detail) VALUES(?, ?, ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }

    /* Bước 2: Gắn 5 tham số vào 5 dấu `?` (ID <= 0 hoặc chuỗi NULL thì bind SQL NULL). */
    if (user_id > 0) {
        sqlite3_bind_int64(stmt, 1, user_id);
    } else {
        sqlite3_bind_null(stmt, 1);
    }

    sqlite3_bind_text(stmt, 2, action, -1, SQLITE_TRANSIENT);

    if (resource_id > 0) {
        sqlite3_bind_int64(stmt, 3, resource_id);
    } else {
        sqlite3_bind_null(stmt, 3);
    }

    sqlite3_bind_text(stmt, 4, result, -1, SQLITE_TRANSIENT);

    if (detail != NULL) {
        sqlite3_bind_text(stmt, 5, detail, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(stmt, 5);
    }

    /* Bước 3 & 4: Thực thi lệnh INSERT và giải phóng statement. */
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (step == SQLITE_DONE) ? RESULT_OK : IO_ERROR;
}
