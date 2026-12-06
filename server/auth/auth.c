#include "auth.h"
#include "../database/db.h"
#include "hash.h"
#include <openssl/crypto.h>
#include <string.h>

/**
 * @brief đọc thông tin công khai của user và thư mục root tương ứng.
 * Đầu vào: user_id là ID đã có trong DB; out là vùng ghi thuộc caller.
 * Đầu ra: RESULT_OK khi tìm đủ user/root, NOT_FOUND khi không có,
 * IO_ERROR khi SQLite lỗi hoặc dữ liệu DB không vừa vùng Profile.
 * Hàm tự finalize statement; chỉ ghi out khi toàn bộ dữ liệu hợp lệ.
 * @param[in] user_id ID người dùng đã xác thực.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
Result auth_profile(int64_t user_id, Profile *out) {
    const char *sql = "SELECT u.id, u.username, u.display_name, r.id "
                      "FROM users AS u "
                      "JOIN resources AS r ON r.owner_id = u.id AND r.parent_id IS NULL "
                      "WHERE u.id = ?";
    sqlite3_stmt *statement = NULL;

    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(statement, 1, user_id);

    /* step trả ROW khi có dữ liệu, DONE khi không tìm thấy, mã khác khi DB lỗi.
     */
    int step = sqlite3_step(statement);
    Result result = IO_ERROR;
    if (step == SQLITE_DONE) {
        result = NOT_FOUND;
    } else if (step == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(statement, 1);
        const unsigned char *display = sqlite3_column_text(statement, 2);
        if (name != NULL && display != NULL && strlen((const char *)name) < sizeof(out->username) &&
            strlen((const char *)display) < sizeof(out->display_name)) {
            Profile value = {0};
            value.id = sqlite3_column_int64(statement, 0);
            value.root_id = sqlite3_column_int64(statement, 3);
            strcpy(value.username, (const char *)name);
            strcpy(value.display_name, (const char *)display);
            *out = value;
            result = RESULT_OK;
        }
    }

    sqlite3_finalize(statement);
    return result;
}

/**
 * @brief tạo tài khoản và root riêng của tài khoản đó.
 * Đầu vào: username/password hợp lệ, thuộc caller; out là vùng nhận Profile.
 * Đầu ra: RESULT_OK, CONFLICT nếu trùng username, INTERNAL_ERROR nếu hash lỗi,
 * hoặc IO_ERROR khi DB lỗi. Không để lại user thiếu root nếu bước sau thất bại.
 * Hash/salt là dữ liệu tạm; statement và transaction được dọn trong hàm.
 * @param[in] username tên người dùng thuộc caller.
 * @param[in] password mật khẩu thuộc caller.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
Result auth_register(const char *username, const char *password, Profile *out) {
    uint8_t salt[SALT_LEN];
    uint8_t hash[HASH_LEN];
    if (password_create(password, strlen(password), salt, hash) < 0) {
        return INTERNAL_ERROR;
    }

    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        OPENSSL_cleanse(hash, sizeof(hash));
        return IO_ERROR;
    }

    Result result = IO_ERROR;
    sqlite3_stmt *statement = NULL;
    const char *insert_user = "INSERT INTO users(username, salt, password_hash, iterations) "
                              "VALUES(?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db, insert_user, -1, &statement, NULL) != SQLITE_OK) {
        goto finish;
    }
    sqlite3_bind_text(statement, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(statement, 2, salt, SALT_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_blob(statement, 3, hash, HASH_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int(statement, 4, HASH_ITERATIONS);

    /* Chỉ sau INSERT thành công mới dùng last_insert_rowid để tạo root. */
    int step = sqlite3_step(statement);
    if (step != SQLITE_DONE) {
        if (sqlite3_errcode(db) == SQLITE_CONSTRAINT) {
            result = CONFLICT;
        }
        goto finish;
    }
    int64_t user_id = sqlite3_last_insert_rowid(db);
    sqlite3_finalize(statement);
    statement = NULL;

    const char *insert_root = "INSERT INTO resources(owner_id, parent_id, name, kind, visibility) "
                              "VALUES(?, NULL, 'root', 'DIR', 'PRIVATE')";
    if (sqlite3_prepare_v2(db, insert_root, -1, &statement, NULL) != SQLITE_OK) {
        goto finish;
    }
    sqlite3_bind_int64(statement, 1, user_id);
    if (sqlite3_step(statement) != SQLITE_DONE) {
        goto finish;
    }
    sqlite3_finalize(statement);
    statement = NULL;

    /* Đọc profile ngay trong transaction để kiểm tra cả user lẫn root. */
    result = auth_profile(user_id, out);

finish:
    sqlite3_finalize(statement);
    if (result == RESULT_OK) {
        if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) {
            OPENSSL_cleanse(hash, sizeof(hash));
            return RESULT_OK;
        }
        result = IO_ERROR;
    }
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    OPENSSL_cleanse(hash, sizeof(hash));
    return result;
}

/**
 * @brief xác thực username/password rồi lấy profile và root.
 * Đầu vào: chuỗi mượn từ request đã được validate; out thuộc caller.
 * Đầu ra: RESULT_OK khi đúng, UNAUTHENTICATED khi user/password sai,
 * IO_ERROR khi DB/hash lỗi; auth_profile có thể trả NOT_FOUND nếu thiếu root.
 * Statement được finalize trước khi trả; không lưu password vào session/DB.
 * @param[in] username tên người dùng thuộc caller.
 * @param[in] password mật khẩu thuộc caller.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
Result auth_login(const char *username, const char *password, Profile *out) {
    const char *sql = "SELECT id, salt, password_hash, iterations "
                      "FROM users WHERE username = ?";
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(statement, 1, username, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(statement);
    Result result = IO_ERROR;
    int64_t user_id = 0;
    if (step == SQLITE_DONE) {
        result = UNAUTHENTICATED;
    } else if (step == SQLITE_ROW) {
        const void *salt = sqlite3_column_blob(statement, 1);
        const void *hash = sqlite3_column_blob(statement, 2);
        if (salt != NULL && hash != NULL && sqlite3_column_bytes(statement, 1) == SALT_LEN &&
            sqlite3_column_bytes(statement, 2) == HASH_LEN) {
            int iterations = sqlite3_column_int(statement, 3);
            int match = password_verify(password, strlen(password), salt, hash, iterations);
            if (match == 1) {
                result = RESULT_OK;
            } else if (match == 0) {
                result = UNAUTHENTICATED;
            }
        }
        user_id = sqlite3_column_int64(statement, 0);
    }
    sqlite3_finalize(statement);

    if (result != RESULT_OK) {
        return result;
    }
    return auth_profile(user_id, out);
}

/**
 * @brief sửa display_name của user đã xác thực rồi đọc lại profile.
 * Đầu vào: user_id từ session, display_name hợp lệ thuộc caller, out thuộc
 * caller. Đầu ra: RESULT_OK, NOT_FOUND nếu user/root không có, IO_ERROR khi
 * SQLite lỗi. Statement được finalize trong hàm; không đổi username hay mật
 * khẩu.
 * @param[in] user_id ID người dùng đã xác thực.
 * @param[in] display_name tên hiển thị mới.
 * @param[out] out vùng ghi kết quả do caller cấp.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
Result auth_update_profile(int64_t user_id, const char *display_name, Profile *out) {
    sqlite3_stmt *statement = NULL;
    const char *sql = "UPDATE users SET display_name = ? WHERE id = ?";
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &statement, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(statement, 1, display_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, user_id);
    int step = sqlite3_step(statement);
    sqlite3_finalize(statement);
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return auth_profile(user_id, out);
}
