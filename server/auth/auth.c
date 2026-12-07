#include "auth.h"
#include "../database/db.h"
#include "hash.h"
#include <stdio.h>
#include <string.h>

/**
 * @brief Đọc thông tin công khai của user (id, username, display_name) kèm ID thư mục gốc (root_id).
 *
 * [Caller]:
 * - dispatch_auth() trong command.c gọi khi nhận lệnh GET_PROFILE (dùng c->user_id đang đăng nhập).
 * - auth_login() bên dưới gọi sau khi xác thực mật khẩu thành công để lấy đủ Profile trả về.
 * - auth_update_profile() bên dưới gọi sau khi UPDATE xong để trả lại Profile mới nhất cho client.
 *
 * @param[in]  user_id ID người dùng cần đọc trong bảng `users`.
 * @param[out] out     Struct Profile do caller cấp để hàm điền dữ liệu vào.
 * @return RESULT_OK nếu tìm thấy, NOT_FOUND nếu không có user/root, IO_ERROR nếu SQLite lỗi.
 */
Result auth_profile(int64_t user_id, Profile *out) {
    /*
     * Nối (JOIN) bảng `users` với bảng `resources` để lấy đồng thời:
     *   cột 0: u.id           (ID tài khoản)
     *   cột 1: u.username     (tên đăng nhập)
     *   cột 2: u.display_name (tên hiển thị)
     *   cột 3: r.id           (ID thư mục gốc của user — là dòng có parent_id IS NULL)
     */
    const char *sql = "SELECT u.id, u.username, u.display_name, r.id "
                      "FROM users AS u "
                      "JOIN resources AS r ON r.owner_id = u.id AND r.parent_id IS NULL "
                      "WHERE u.id = ?";
    sqlite3_stmt *stmt = NULL;

    /* Bước 1: Biên dịch câu SQL thành statement (`-1` để SQLite tự tính độ dài chuỗi sql). */
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }

    /* Bước 2: Điền giá trị `user_id` vào dấu `?` thứ 1 (trong SQLite, dấu `?` đánh số từ 1). */
    sqlite3_bind_int64(stmt, 1, user_id);

    /* Bước 3: Chạy truy vấn bằng sqlite3_step():
     * - SQLITE_ROW : tìm thấy dòng dữ liệu -> đọc từng cột bằng sqlite3_column_* (đánh số từ 0).
     * - SQLITE_DONE: chạy xong nhưng không có dòng nào khớp -> không tồn tại user/root. */
    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return NOT_FOUND;
    }
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return IO_ERROR;
    }

    /* Đọc 4 cột kết quả và chép an toàn vào struct `*out` của caller. */
    const char *name = (const char *)sqlite3_column_text(stmt, 1);
    const char *display = (const char *)sqlite3_column_text(stmt, 2);
    memset(out, 0, sizeof(*out));
    out->id = sqlite3_column_int64(stmt, 0);
    out->root_id = sqlite3_column_int64(stmt, 3);
    if (name != NULL) {
        snprintf(out->username, sizeof(out->username), "%s", name);
    }
    if (display != NULL) {
        snprintf(out->display_name, sizeof(out->display_name), "%s", display);
    }

    /* Bước 4: Giải phóng bộ nhớ của statement trước khi thoát hàm. */
    sqlite3_finalize(stmt);
    return RESULT_OK;
}

/**
 * @brief Đăng ký tài khoản mới và tạo luôn thư mục gốc 'root' cho tài khoản đó.
 *
 * [Caller]:
 * - dispatch_auth() trong command.c gọi khi nhận lệnh REGISTER (sau khi đã validate username/password).
 * - Nếu trả về RESULT_OK, dispatch_auth() dùng `profile_json(&profile)` đóng gói JSON trả về client.
 * - Lưu ý: REGISTER xong chỉ tạo tài khoản, caller chưa đặt c->authenticated = 1.
 *
 * @param[in]  username Tên đăng nhập mới.
 * @param[in]  password Mật khẩu gốc người dùng nhập.
 * @param[out] out      Struct Profile nhận thông tin tài khoản vừa tạo.
 * @return RESULT_OK khi thành công, CONFLICT nếu trùng username,
 *         INTERNAL_ERROR nếu băm mật khẩu lỗi, IO_ERROR nếu SQLite lỗi.
 */
Result auth_register(const char *username, const char *password, Profile *out) {
    /* Bước 1: Sinh salt ngẫu nhiên 16 byte và băm mật khẩu ra 32 byte bằng PBKDF2. */
    uint8_t salt[SALT_LEN];
    uint8_t hash[HASH_LEN];
    if (password_create(password, strlen(password), salt, hash) < 0) {
        return INTERNAL_ERROR;
    }

    /* Bước 2: Mở transaction để gộp 2 lệnh INSERT (tạo user + tạo thư mục root) làm một.
     * Nếu tạo user xong mà tạo root bị lỗi, ta ROLLBACK để không để lại user thiếu thư mục gốc. */
    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }

    /* Bước 3: Chèn dòng tài khoản mới vào bảng `users`. */
    const char *insert_user =
        "INSERT INTO users(username, salt, password_hash, iterations) VALUES(?, ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, insert_user, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }

    /* Gắn 4 giá trị vào 4 dấu `?` (SQLITE_TRANSIENT bảo SQLite tự copy dữ liệu sang vùng nhớ riêng). */
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, salt, SALT_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 3, hash, HASH_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, HASH_ITERATIONS);

    /* Với lệnh INSERT, thành công sẽ trả về SQLITE_DONE. */
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        /* Cột username có ràng buộc UNIQUE -> nếu trùng tên đã tồn tại, SQLite trả SQLITE_CONSTRAINT. */
        int is_duplicate = (sqlite3_errcode(db) == SQLITE_CONSTRAINT);
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return is_duplicate ? CONFLICT : IO_ERROR;
    }

    /* Lấy ID tự tăng (PRIMARY KEY) mà SQLite vừa cấp cho user mới. */
    int64_t user_id = sqlite3_last_insert_rowid(db);

    /* Bước 4: Tạo thư mục gốc 'root' (parent_id = NULL) thuộc sở hữu của user_id vừa tạo. */
    const char *insert_root = "INSERT INTO resources(owner_id, parent_id, name, kind, visibility) "
                              "VALUES(?, NULL, 'root', 'DIR', 'PRIVATE')";
    if (sqlite3_prepare_v2(db, insert_root, -1, &stmt, NULL) != SQLITE_OK) {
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

    /* Lấy ID của thư mục gốc 'root' vừa tạo trong bảng `resources`. */
    int64_t root_id = sqlite3_last_insert_rowid(db);

    /* Bước 5: Chốt (COMMIT) cả 2 lệnh INSERT xuống file DB. */
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }

    /* Bước 6: Điền thông tin công khai vào struct `*out` để caller tạo JSON trả về cho client. */
    memset(out, 0, sizeof(*out));
    out->id = user_id;
    out->root_id = root_id;
    snprintf(out->username, sizeof(out->username), "%s", username);
    out->display_name[0] = '\0'; /* Tài khoản mới chưa đặt tên hiển thị. */
    return RESULT_OK;
}

/**
 * @brief Xác thực đăng nhập theo username/password và lấy Profile kèm root_id.
 *
 * [Caller]:
 * - dispatch_auth() trong command.c gọi khi nhận lệnh LOGIN.
 * - Nếu trả về RESULT_OK, dispatch_auth() bật phiên đăng nhập trên socket `c`:
 *   c->authenticated = 1, c->user_id = profile.id, c->cwd_id = profile.root_id, c->root_id = profile.root_id.
 *
 * @param[in]  username Tên đăng nhập gửi từ client.
 * @param[in]  password Mật khẩu gửi từ client.
 * @param[out] out      Struct Profile nhận thông tin tài khoản khi đăng nhập thành công.
 * @return RESULT_OK nếu đúng, UNAUTHENTICATED nếu không có user hoặc sai mật khẩu, IO_ERROR nếu DB lỗi.
 */
Result auth_login(const char *username, const char *password, Profile *out) {
    /* Bước 1: Tìm dòng user theo username để lấy id, salt, password_hash và số vòng iterations. */
    const char *sql =
        "SELECT id, salt, password_hash, iterations FROM users WHERE username = ?";
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);

    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) {
        /* Không tìm thấy username trong DB -> báo chưa xác thực được (UNAUTHENTICATED). */
        sqlite3_finalize(stmt);
        return UNAUTHENTICATED;
    }
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return IO_ERROR;
    }

    /* Bước 2: Đọc dữ liệu băm từ dòng vừa tìm được (cột 0=id, 1=salt, 2=password_hash, 3=iterations). */
    int64_t user_id = sqlite3_column_int64(stmt, 0);
    const void *salt = sqlite3_column_blob(stmt, 1);
    const void *hash = sqlite3_column_blob(stmt, 2);
    int iterations = sqlite3_column_int(stmt, 3);

    /* Gọi password_verify() để băm lại mật khẩu người dùng vừa nhập và so với hash trong DB. */
    int match = -1;
    if (salt != NULL && hash != NULL) {
        match = password_verify(password, strlen(password), salt, hash, iterations);
    }
    sqlite3_finalize(stmt);

    if (match == 0) {
        return UNAUTHENTICATED; /* Mật khẩu không khớp. */
    }
    if (match < 0) {
        return IO_ERROR; /* Lỗi kỹ thuật khi tính hash. */
    }

    /* Bước 3: Mật khẩu đúng -> gọi auth_profile() đọc đầy đủ Profile + root_id trả về cho caller. */
    return auth_profile(user_id, out);
}

/**
 * @brief Cập nhật tên hiển thị (display_name) của user đang đăng nhập rồi đọc lại Profile mới.
 *
 * [Caller]:
 * - dispatch_auth() trong command.c gọi khi nhận lệnh UPDATE_PROFILE (chỉ khi đã đăng nhập).
 * - Sau khi trả RESULT_OK, dispatch_auth() đóng gói `*out` thành JSON trả về cho client.
 *
 * @param[in]  user_id      ID tài khoản lấy từ phiên c->user_id.
 * @param[in]  display_name Tên hiển thị mới.
 * @param[out] out          Struct Profile nhận kết quả sau cập nhật.
 * @return RESULT_OK nếu thành công, NOT_FOUND/IO_ERROR nếu DB lỗi.
 */
Result auth_update_profile(int64_t user_id, const char *display_name, Profile *out) {
    /* Bước 1: Chạy câu lệnh UPDATE sửa cột display_name theo đúng user_id. */
    const char *sql = "UPDATE users SET display_name = ? WHERE id = ?";
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, display_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, user_id);

    /* Với lệnh UPDATE, thành công trả về SQLITE_DONE. */
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* Bước 2: Đọc lại hồ sơ mới nhất trong DB để trả về cho client xác nhận. */
    return auth_profile(user_id, out);
}
