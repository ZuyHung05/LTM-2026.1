#include "audit.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <stddef.h>

/* Ghi 1 dòng nhật ký vào bảng `audit_logs` (ID <= 0 hoặc detail == NULL thì lưu SQL NULL). */
Result audit_log(int64_t user_id, const char *action, int64_t resource_id, const char *result,
                 const char *detail) {
    if (action == NULL || result == NULL) {
        return BAD_REQUEST;
    }

    const char *sql =
        "INSERT INTO audit_logs(user_id, action, resource_id, result, detail) VALUES(?, ?, ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }

    if (user_id > 0) sqlite3_bind_int64(stmt, 1, user_id);
    else sqlite3_bind_null(stmt, 1);

    sqlite3_bind_text(stmt, 2, action, -1, SQLITE_TRANSIENT);

    if (resource_id > 0) sqlite3_bind_int64(stmt, 3, resource_id);
    else sqlite3_bind_null(stmt, 3);

    sqlite3_bind_text(stmt, 4, result, -1, SQLITE_TRANSIENT);

    if (detail != NULL) sqlite3_bind_text(stmt, 5, detail, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 5);

    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (step == SQLITE_DONE) ? RESULT_OK : IO_ERROR;
}
