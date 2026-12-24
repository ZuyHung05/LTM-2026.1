#include "auth.h"
#include "../database/db.h"
#include "hash.h"
#include <stdio.h>
#include <string.h>

/**
 * @brief Đọc thông tin hồ sơ công khai của user kèm ID thư mục gốc `root` (`parent_id IS NULL`).
 *
 * @param[in]  user_id  ID người dùng cần tra cứu.
 * @param[out] out      Struct nhận thông tin hồ sơ (thuộc caller).
 * @return RESULT_OK nếu tìm thấy; NOT_FOUND nếu không tồn tại; IO_ERROR nếu SQLite lỗi.
 */
Result auth_profile(int64_t user_id, Profile *out) {
    const char *sql = "SELECT u.id, u.username, u.display_name, r.id "
                      "FROM users u "
                      "JOIN resources r ON r.owner_id = u.id AND r.parent_id IS NULL "
                      "WHERE u.id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, user_id);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return (step == SQLITE_DONE) ? NOT_FOUND : IO_ERROR;
    }

    memset(out, 0, sizeof(*out));
    out->id = sqlite3_column_int64(stmt, 0);
    out->root_id = sqlite3_column_int64(stmt, 3);
    snprintf(out->username, sizeof(out->username), "%s", (const char *)sqlite3_column_text(stmt, 1));
    snprintf(out->display_name, sizeof(out->display_name), "%s",
             (const char *)sqlite3_column_text(stmt, 2));
    sqlite3_finalize(stmt);
    return RESULT_OK;
}

/**
 * @brief Đăng ký tài khoản mới và tạo sẵn thư mục gốc `root` trong cùng 1 transaction SQLite.
 *
 * Nếu bất kỳ bước nào lỗi sẽ `ROLLBACK` để không để lại user thiếu thư mục root.
 *
 * @param[in]  username  Tên đăng nhập hợp lệ.
 * @param[in]  password  Mật khẩu thuần để sinh salt và băm PBKDF2-SHA256.
 * @param[out] out       Struct nhận hồ sơ vừa tạo kèm `root_id` (thuộc caller).
 * @return RESULT_OK khi thành công; CONFLICT nếu trùng username;
 *         INTERNAL_ERROR nếu băm lỗi; IO_ERROR nếu SQLite lỗi.
 */
Result auth_register(const char *username, const char *password, Profile *out) {
    uint8_t salt[SALT_LEN], hash[HASH_LEN];
    if (password_create(password, strlen(password), salt, hash) < 0) {
        return INTERNAL_ERROR;
    }

    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return IO_ERROR;

    /* 1. Thêm user vào bảng `users`. */
    const char *sql_user =
        "INSERT INTO users(username, salt, password_hash, iterations) VALUES(?, ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql_user, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, salt, SALT_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 3, hash, HASH_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, HASH_ITERATIONS);

    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        int dup = (sqlite3_errcode(db) == SQLITE_CONSTRAINT);
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return dup ? CONFLICT : IO_ERROR;
    }
    int64_t user_id = sqlite3_last_insert_rowid(db);

    /* 2. Tạo thư mục gốc 'root' (parent_id = NULL) cho user mới. */
    const char *sql_root = "INSERT INTO resources(owner_id, parent_id, name, kind, visibility) "
                           "VALUES(?, NULL, 'root', 'DIR', 'PRIVATE')";
    if (sqlite3_prepare_v2(db, sql_root, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, user_id);
    step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    int64_t root_id = sqlite3_last_insert_rowid(db);

    /* 3. Chốt transaction và điền Profile trả về. */
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    memset(out, 0, sizeof(*out));
    out->id = user_id;
    out->root_id = root_id;
    snprintf(out->username, sizeof(out->username), "%s", username);
    return RESULT_OK;
}

/**
 * @brief Xác thực thông tin đăng nhập theo `username`/`password` và đọc hồ sơ kèm `root_id`.
 *
 * @param[in]  username  Tên đăng nhập cần kiểm tra.
 * @param[in]  password  Mật khẩu cần đối chiếu với salt/hash trong SQLite.
 * @param[out] out       Struct nhận hồ sơ người dùng khi xác thực đúng (thuộc caller).
 * @return RESULT_OK khi hợp lệ; UNAUTHENTICATED nếu sai tài khoản/mật khẩu; IO_ERROR nếu DB/hash lỗi.
 */
Result auth_login(const char *username, const char *password, Profile *out) {
    const char *sql = "SELECT id, salt, password_hash, iterations FROM users WHERE username = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return (step == SQLITE_DONE) ? UNAUTHENTICATED : IO_ERROR;
    }

    int64_t user_id = sqlite3_column_int64(stmt, 0);
    const void *salt = sqlite3_column_blob(stmt, 1);
    const void *hash = sqlite3_column_blob(stmt, 2);
    int iter = sqlite3_column_int(stmt, 3);
    int match = password_verify(password, strlen(password), salt, hash, iter);
    sqlite3_finalize(stmt);

    if (match != 1) {
        return (match == 0) ? UNAUTHENTICATED : IO_ERROR;
    }
    return auth_profile(user_id, out);
}

/**
 * @brief Cập nhật tên hiển thị `display_name` trong SQLite và đọc lại hồ sơ mới nhất.
 *
 * @param[in]  user_id       ID người dùng cần cập nhật.
 * @param[in]  display_name  Tên hiển thị mới (UTF-8, được phép rỗng).
 * @param[out] out           Struct nhận hồ sơ sau cập nhật (thuộc caller).
 * @return RESULT_OK nếu thành công; NOT_FOUND nếu user không tồn tại; IO_ERROR nếu SQLite lỗi.
 */
Result auth_update_profile(int64_t user_id, const char *display_name, Profile *out) {
    const char *sql = "UPDATE users SET display_name = ? WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, display_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, user_id);

    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }
    return auth_profile(user_id, out);
}

/**
 * @brief Xác minh mật khẩu cũ rồi cập nhật salt, hash và số vòng lặp PBKDF2 mới trong SQLite.
 *
 * @param[in] user_id       ID người dùng đã đăng nhập.
 * @param[in] old_password  Mật khẩu hiện tại cần đối chiếu.
 * @param[in] new_password  Mật khẩu mới cần băm và lưu.
 * @return RESULT_OK khi thành công; FORBIDDEN nếu mật khẩu cũ sai;
 *         NOT_FOUND nếu không tìm thấy user; INTERNAL_ERROR khi băm lỗi; IO_ERROR khi SQLite lỗi.
 */
Result auth_change_password(int64_t user_id, const char *old_password, const char *new_password) {
    /* 1. Đọc salt/hash/iterations hiện tại của user từ SQLite. */
    const char *sql_get = "SELECT salt, password_hash, iterations FROM users WHERE id = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql_get, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, user_id);

    int step = sqlite3_step(stmt);
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return (step == SQLITE_DONE) ? NOT_FOUND : IO_ERROR;
    }

    const void *salt = sqlite3_column_blob(stmt, 0);
    const void *hash = sqlite3_column_blob(stmt, 1);
    int salt_len = sqlite3_column_bytes(stmt, 0);
    int hash_len = sqlite3_column_bytes(stmt, 1);
    int iter = sqlite3_column_int(stmt, 2);
    int match = -1;
    if (salt != NULL && hash != NULL && salt_len == SALT_LEN && hash_len == HASH_LEN) {
        match = password_verify(old_password, strlen(old_password), salt, hash, iter);
    }
    sqlite3_finalize(stmt);

    if (match == 0) {
        return FORBIDDEN;
    }
    if (match != 1) {
        return IO_ERROR;
    }

    /* 2. Sinh salt mới và băm mật khẩu mới bằng PBKDF2-HMAC-SHA256. */
    uint8_t new_salt[SALT_LEN];
    uint8_t new_hash[HASH_LEN];
    if (password_create(new_password, strlen(new_password), new_salt, new_hash) < 0) {
        return INTERNAL_ERROR;
    }

    /* 3. Cập nhật salt/hash/iterations mới vào bảng users. */
    const char *sql_upd =
        "UPDATE users SET salt = ?, password_hash = ?, iterations = ? WHERE id = ?";
    if (sqlite3_prepare_v2(db_handle(), sql_upd, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_blob(stmt, 1, new_salt, SALT_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, new_hash, HASH_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, HASH_ITERATIONS);
    sqlite3_bind_int64(stmt, 4, user_id);

    step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (step == SQLITE_DONE) ? RESULT_OK : IO_ERROR;
}
