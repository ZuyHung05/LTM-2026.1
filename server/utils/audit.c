#include "audit.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <stddef.h>

/**
 * @brief Ghi kết quả cuối của một thao tác vào bảng audit_logs.
 * Không ghi password hoặc payload. ID <= 0 được lưu NULL.
 * @param[in] user_id ID actor, 0 nếu chưa xác định.
 * @param[in] action Tên lệnh cố định của server.
 * @param[in] resource_id ID liên quan, 0 nếu không có.
 * @param[in] result Tên mã kết quả.
 * @param[in] detail Chi tiết cố định hoặc NULL.
 * @return RESULT_OK nếu INSERT xong, BAD_REQUEST nếu thiếu chuỗi,
 *         IO_ERROR nếu SQLite lỗi.
 */
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, const char *result,
                 const char *detail) {
    if (!action || !result) {
        return BAD_REQUEST;
    }
    sqlite3_stmt *statement = NULL;
    const char *sql =
        "INSERT INTO audit_logs(user_id,action,resource_id,result,detail) VALUES(?,?,?,?,?)";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    if (user_id > 0) {
        sqlite3_bind_int64(statement, 1, user_id);
    } else {
        sqlite3_bind_null(statement, 1);
    }
    sqlite3_bind_text(statement, 2, action, -1, SQLITE_TRANSIENT);
    if (resource_id > 0) {
        sqlite3_bind_int64(statement, 3, resource_id);
    } else {
        sqlite3_bind_null(statement, 3);
    }
    sqlite3_bind_text(statement, 4, result, -1, SQLITE_TRANSIENT);
    if (detail) {
        sqlite3_bind_text(statement, 5, detail, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(statement, 5);
    }
    int step = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return step == SQLITE_DONE ? RESULT_OK : IO_ERROR;
}
