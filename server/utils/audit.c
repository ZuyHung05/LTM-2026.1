#include "audit.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <stddef.h>

/**
 * @brief Ghi một bản ghi kiểm toán vào bảng `audit_logs` trong SQLite.
 *
 * Các giá trị `user_id <= 0`, `resource_id <= 0` hoặc `detail == NULL` được bind là SQL NULL.
 * Tuyệt đối không truyền mật khẩu, token, payload hay đường dẫn blob vào `detail`.
 *
 * @param[in] user_id      ID người thực hiện thao tác (<= 0 nếu chưa đăng nhập).
 * @param[in] action       Tên thao tác hợp lệ (bắt buộc khác NULL).
 * @param[in] resource_id  ID tài nguyên liên quan (<= 0 nếu không có).
 * @param[in] result       Chuỗi mã kết quả (`"OK"`, `"FORBIDDEN"`, ...; khác NULL).
 * @param[in] detail       Thông tin bổ sung ngắn gọn, an toàn (có thể NULL).
 * @return RESULT_OK nếu chèn thành công; BAD_REQUEST nếu thiếu `action`/`result`; IO_ERROR nếu DB lỗi.
 */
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
