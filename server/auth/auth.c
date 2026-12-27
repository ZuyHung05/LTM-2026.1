/*
 * Tài khoản: REGISTER, LOGIN, LOGOUT, GET_PROFILE, UPDATE_PROFILE, CHANGE_PASSWORD.
 * Phần đầu là các hàm dùng chung, phần sau mỗi lệnh một hàm handle_xxx.
 */
#include "auth.h"
#include "../database/db.h"
#include "../protocol/command.h"
#include "../resources/locks.h"
#include "../transfer/transfer.h"
#include "hash.h"
#include <stdio.h>
#include <string.h>

/* ==================== 1. Hàm dùng chung ==================== */

/**
 * @brief Kiểm tra username: 3..32 ký tự, chỉ gồm chữ không dấu, số và gạch dưới.
 *
 * @param[in] name  Chuỗi client gửi, có thể NULL.
 * @return 1 nếu hợp lệ; 0 nếu không.
 */
static int valid_username(const char *name) {
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    if (name == NULL || strlen(name) < 3 || strlen(name) > 32) {
        return 0;
    }
    /* strspn đếm số ký tự đầu chuỗi thuộc bảng cho phép; bằng cả chuỗi nghĩa là không có ký tự lạ. */
    return strspn(name, allowed) == strlen(name);
}

/**
 * @brief Kiểm tra mật khẩu dài 8..128 byte.
 *
 * @param[in] password  Chuỗi client gửi, có thể NULL.
 * @return 1 nếu hợp lệ; 0 nếu không.
 */
static int valid_password(const char *password) {
    return password != NULL && strlen(password) >= 8 && strlen(password) <= 128;
}

/**
 * @brief Đọc hồ sơ của một user kèm ID thư mục root của người đó.
 *
 * @param[in]  user_id  ID người dùng.
 * @param[out] out      Nhận hồ sơ.
 * @return RESULT_OK; NOT_FOUND nếu không có user; IO_ERROR nếu SQLite lỗi.
 */
static Result load_profile(int64_t user_id, Profile *out) {
    /* 1. Chuẩn bị câu SQL ghép bảng users với thư mục gốc (parent_id IS NULL) của user đó. */
    const char *sql =
        "SELECT u.id, u.username, u.display_name, r.id "
        "FROM users u "
        "JOIN resources r ON r.owner_id = u.id AND r.parent_id IS NULL "
        "WHERE u.id = ?";

    sqlite3_stmt *stmt = db_prepare(sql); /* Biên dịch câu SQL thành prepared statement (chống SQL Injection). */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, user_id); /* Gán giá trị `user_id` vào dấu `?` thứ 1 trong câu WHERE u.id = ?. */

    /* 2. Chạy truy vấn: SQLITE_ROW = tìm thấy, SQLITE_DONE = không có user, khác = lỗi DB. */
    int step = sqlite3_step(stmt); /* Thực thi câu SELECT và lấy dòng kết quả đầu tiên. */
    if (step == SQLITE_DONE) {
        sqlite3_finalize(stmt); /* Giải phóng statement để không rò rỉ bộ nhớ / không giữ khóa DB. */
        return NOT_FOUND;
    }
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt); /* Giải phóng statement trước khi thoát nhánh lỗi. */
        return IO_ERROR;
    }

    /* 3. Chép 4 cột kết quả vào struct Profile rồi giải phóng statement. */
    const char *username = (const char *)sqlite3_column_text(stmt, 1);     /* Đọc cột 1 (u.username); con trỏ chỉ sống tới lúc finalize. */
    const char *display_name = (const char *)sqlite3_column_text(stmt, 2); /* Đọc cột 2 (u.display_name). */

    out->id = sqlite3_column_int64(stmt, 0); /* Đọc cột 0 (u.id) dạng số nguyên 64-bit. */
    snprintf(out->username, sizeof(out->username), "%s", username);
    snprintf(out->display_name, sizeof(out->display_name), "%s", display_name);
    out->root_id = sqlite3_column_int64(stmt, 3); /* Đọc cột 3 (r.id - ID thư mục gốc của user). */

    sqlite3_finalize(stmt); /* Hủy statement sau khi đã chép xong toàn bộ cột ra `out`. */
    return RESULT_OK;
}

/**
 * @brief Đổi hồ sơ sang JSON để trả cho client. Không bao giờ có salt hay hash.
 *
 * @param[in] p  Hồ sơ cần đổi.
 * @return Object JSON mới, người gọi sở hữu.
 */
static cJSON *profile_json(const Profile *p) {
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(obj, "id", (double)p->id);
    cJSON_AddNumberToObject(obj, "root_id", (double)p->root_id);
    cJSON_AddStringToObject(obj, "username", p->username);
    cJSON_AddStringToObject(obj, "display_name", p->display_name);
    return obj;
}

/**
 * @brief So mật khẩu người dùng nhập với salt và hash lưu trong DB.
 *
 * @param[in] user_id   ID người dùng.
 * @param[in] password  Mật khẩu vừa nhập.
 * @return RESULT_OK nếu đúng; UNAUTHENTICATED nếu sai; NOT_FOUND nếu không có user;
 *         IO_ERROR nếu SQLite lỗi hoặc dữ liệu hash bị hỏng.
 */
static Result check_password(int64_t user_id, const char *password) {
    /* 1. Đọc salt, hash và số vòng băm đã lưu lúc đăng ký. */
    sqlite3_stmt *stmt =
        db_prepare("SELECT salt, password_hash, iterations FROM users WHERE id = ?");
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, user_id); /* Gán `user_id` vào dấu `?` thứ 1 (WHERE id = ?). */
    int step = sqlite3_step(stmt); /* Chạy SELECT lấy dòng salt/hash của user. */
    if (step != SQLITE_ROW) {
        sqlite3_finalize(stmt); /* Hủy statement trước khi thoát. */
        if (step == SQLITE_DONE) {
            return NOT_FOUND;
        }
        return IO_ERROR;
    }

    /* 2. DB không lưu mật khẩu gốc: băm lại mật khẩu vừa nhập với đúng salt cũ rồi so hai hash.
     *    Phải so xong mới finalize, vì con trỏ column_blob chỉ sống tới lúc đó. */
    int match = -1;
    if (sqlite3_column_bytes(stmt, 0) == SALT_LEN && /* Kiểm cột 0 (salt) đủ 16 byte. */
        sqlite3_column_bytes(stmt, 1) == HASH_LEN) { /* Kiểm cột 1 (password_hash) đủ 32 byte. */
        match = password_verify(password, strlen(password),
                                sqlite3_column_blob(stmt, 0), /* Đọc mảng byte salt (cột 0). */
                                sqlite3_column_blob(stmt, 1), /* Đọc mảng byte hash (cột 1). */
                                sqlite3_column_int(stmt, 2)); /* Đọc số vòng lặp PBKDF2 (cột 2). */
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi so khớp xong. */

    if (match < 0) {
        return IO_ERROR;
    }
    if (match == 0) {
        return UNAUTHENTICATED;
    }
    return RESULT_OK;
}

/* ==================== 2. REGISTER ==================== */

/**
 * @brief Thêm user mới và thư mục root của người đó trong cùng một transaction.
 *
 * @param[in]  username  Tên đăng nhập đã kiểm tra.
 * @param[in]  password  Mật khẩu đã kiểm tra.
 * @param[out] out       Nhận hồ sơ mới, chỉ ghi khi thành công.
 * @return RESULT_OK; CONFLICT nếu trùng username; INTERNAL_ERROR nếu băm lỗi; IO_ERROR nếu SQLite lỗi.
 */
Result auth_register(const char *username, const char *password, Profile *out) {
    /* 1. Sinh salt ngẫu nhiên và băm mật khẩu. DB chỉ lưu salt và hash. */
    uint8_t salt[SALT_LEN], hash[HASH_LEN];
    if (password_create(password, strlen(password), salt, hash) < 0) { /* Sinh 16B salt + băm 32B PBKDF2-SHA256. */
        return INTERNAL_ERROR;
    }

    /* 2. Mở transaction để không bao giờ có user mà thiếu thư mục root. */
    Result r = db_begin(); /* Chạy SQL BEGIN mở transaction. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Thêm user. Cột username là UNIQUE nên trùng tên thì SQLite báo lỗi -> CONFLICT. */
    sqlite3_stmt *stmt = db_prepare( /* Biên dịch câu SQL INSERT bảng users. */
        "INSERT INTO users(username, salt, password_hash, iterations) VALUES(?, ?, ?, ?)");
    if (stmt == NULL) {
        return db_end(IO_ERROR); /* ROLLBACK transaction vì lỗi chuẩn bị câu lệnh. */
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);       /* Gán chuỗi `username` vào `?` thứ 1 (-1 = tự đo strlen). */
    sqlite3_bind_blob(stmt, 2, salt, SALT_LEN, SQLITE_TRANSIENT);     /* Gán 16 byte nhị phân `salt` vào `?` thứ 2. */
    sqlite3_bind_blob(stmt, 3, hash, HASH_LEN, SQLITE_TRANSIENT);     /* Gán 32 byte nhị phân `hash` vào `?` thứ 3. */
    sqlite3_bind_int(stmt, 4, HASH_ITERATIONS);                       /* Gán số vòng lặp PBKDF2 vào `?` thứ 4. */
    r = db_finish_write(stmt); /* Thực thi INSERT user và tự finalize statement. */
    if (r != RESULT_OK) {
        return db_end(r); /* ROLLBACK (trả CONFLICT nếu trùng username). */
    }
    int64_t user_id = sqlite3_last_insert_rowid(db_handle()); /* Lấy ID tự tăng vừa sinh ra của user mới. */

    /* 4. Thêm thư mục root: parent_id là NULL, chủ là user vừa tạo. */
    stmt = db_prepare("INSERT INTO resources(owner_id, parent_id, name, kind, visibility) " /* Tạo thư mục gốc của user. */
                      "VALUES(?, NULL, 'root', 'DIR', 'PRIVATE')");
    if (stmt == NULL) {
        return db_end(IO_ERROR); /* ROLLBACK cả user vừa thêm. */
    }
    sqlite3_bind_int64(stmt, 1, user_id); /* Gán `user_id` làm chủ (owner_id) vào `?` thứ 1. */
    r = db_finish_write(stmt); /* Thực thi INSERT thư mục gốc và finalize statement. */
    if (r != RESULT_OK) {
        return db_end(IO_ERROR); /* ROLLBACK; không trả CONFLICT kẻo nhầm là trùng username. */
    }
    r = db_end(RESULT_OK); /* COMMIT cả user lẫn thư mục gốc cùng lúc. */
    if (r != RESULT_OK) {
        return r;
    }
    return load_profile(user_id, out); /* Đọc lại hồ sơ + root_id từ DB để trả về. */
}

/**
 * @brief REGISTER {username, password}: tạo tài khoản, không tự đăng nhập.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận hồ sơ tài khoản mới.
 * @return RESULT_OK, INVALID_STATE nếu đang đăng nhập, BAD_REQUEST, CONFLICT hoặc lỗi hệ thống.
 */
Result handle_register(Client *c, const cJSON *args, cJSON **data) {
    if (c->authenticated) {
        return INVALID_STATE;
    }
    const char *username = json_text(args, "username"); /* Đọc trường username từ JSON args. */
    const char *password = json_text(args, "password"); /* Đọc trường password từ JSON args. */
    if (!valid_username(username) || !valid_password(password)) { /* Kiểm 3..32 ký tự hợp lệ và mật khẩu 8..128B. */
        return BAD_REQUEST;
    }

    Profile profile;
    Result r = auth_register(username, password, &profile); /* Tạo user + thư mục root trong 1 transaction. */
    if (r != RESULT_OK) {
        return r;
    }
    *data = profile_json(&profile); /* Chuyển hồ sơ sang object JSON (không lộ salt/hash). */
    return RESULT_OK;
}

/* ==================== 3. LOGIN, LOGOUT ==================== */

/**
 * @brief LOGIN {username, password}: kiểm mật khẩu rồi ghi nhớ người dùng vào kết nối này.
 *
 * Phiên đăng nhập chính là các trường `authenticated`, `user_id` trong `Client`, nên socket đóng
 * là hết phiên. Nhập sai 5 lần trên một kết nối thì bị từ chối luôn.
 *
 * @param[in,out] c     Kết nối gửi lệnh.
 * @param[in]     args  Tham số của lệnh.
 * @param[out]    data  Nhận hồ sơ người dùng.
 * @return RESULT_OK, INVALID_STATE nếu đã đăng nhập, FORBIDDEN nếu sai quá nhiều lần,
 *         BAD_REQUEST, UNAUTHENTICATED nếu sai tài khoản hoặc mật khẩu, hoặc IO_ERROR.
 */
Result handle_login(Client *c, const cJSON *args, cJSON **data) {
    if (c->authenticated) {
        return INVALID_STATE;
    }
    if (c->login_failures >= MAX_LOGIN_FAILURES) {
        return FORBIDDEN;
    }

    /* 1. Đọc tham số. */
    const char *username = json_text(args, "username"); /* Đọc trường username từ JSON args. */
    const char *password = json_text(args, "password"); /* Đọc trường password từ JSON args. */
    if (!valid_username(username) || !valid_password(password)) { /* Kiểm định dạng username/password. */
        return BAD_REQUEST;
    }

    /* 2. Tìm user theo tên. */
    sqlite3_stmt *stmt = db_prepare("SELECT id FROM users WHERE username = ?"); /* Chuẩn bị câu truy vấn tìm user_id. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT); /* Gán `username` vào `?` thứ 1 (WHERE username = ?). */
    int step = sqlite3_step(stmt); /* Chạy SELECT tìm user. */
    int64_t user_id = 0;
    if (step == SQLITE_ROW) {
        user_id = sqlite3_column_int64(stmt, 0); /* Đọc cột 0 (id của user tìm thấy). */
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi đọc xong. */
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        return IO_ERROR;
    }

    /* 3. Kiểm mật khẩu. Không có user cũng trả cùng mã lỗi, để không lộ tên nào đã tồn tại. */
    Result r = UNAUTHENTICATED;
    if (step == SQLITE_ROW) {
        r = check_password(user_id, password); /* Đối chiếu mật khẩu nhập với salt/hash lưu trong DB. */
    }
    if (r == UNAUTHENTICATED) {
        c->login_failures++;
    }
    if (r != RESULT_OK) {
        return r;
    }

    /* 4. Đúng: gắn người dùng vào kết nối, bắt đầu ở thư mục root. */
    Profile profile;
    r = load_profile(user_id, &profile); /* Nạp hồ sơ + root_id của user từ DB. */
    if (r != RESULT_OK) {
        return r;
    }
    c->login_failures = 0;
    c->authenticated = 1;
    c->user_id = profile.id;
    c->root_id = profile.root_id;
    c->cwd_id = profile.root_id;
    *data = profile_json(&profile); /* Đóng gói hồ sơ sang JSON trả về client. */
    return RESULT_OK;
}

/**
 * @brief LOGOUT {}: xóa phiên nhưng giữ kết nối TCP để đăng nhập lại được.
 *
 * @param[in,out] c  Kết nối gửi lệnh.
 * @return RESULT_OK; UNAUTHENTICATED nếu chưa đăng nhập.
 */
Result handle_logout(Client *c) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* Bỏ lần truyền file dở và nhả khóa trước, khi vẫn còn biết user_id để ghi audit.
     * (c - clients) là vị trí của client này trong mảng clients. */
    transfer_abort(c); /* Hủy upload/download đang chạy dở và ghi audit IO_ERROR. */
    lock_release_client((int)(c - clients)); /* Nhả mọi khóa đọc/ghi và tên đặt chỗ của slot này. */

    c->authenticated = 0;
    c->user_id = 0;
    c->cwd_id = 0;
    c->root_id = 0;
    return RESULT_OK;
}

/* ==================== 4. Hồ sơ và mật khẩu ==================== */

/**
 * @brief GET_PROFILE {}: trả hồ sơ của người đang đăng nhập.
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[out] data  Nhận hồ sơ.
 * @return RESULT_OK, UNAUTHENTICATED, NOT_FOUND hoặc IO_ERROR.
 */
Result handle_get_profile(Client *c, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    Profile profile;
    Result r = load_profile(c->user_id, &profile); /* Đọc hồ sơ + root_id hiện tại từ SQLite. */
    if (r != RESULT_OK) {
        return r;
    }
    *data = profile_json(&profile); /* Chuyển hồ sơ sang JSON (không có salt/hash). */
    return RESULT_OK;
}

/**
 * @brief UPDATE_PROFILE {display_name}: đổi tên hiển thị (tối đa 100 byte, được để rỗng).
 *
 * @param[in]  c     Kết nối gửi lệnh.
 * @param[in]  args  Tham số của lệnh.
 * @param[out] data  Nhận hồ sơ sau khi đổi.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST hoặc IO_ERROR.
 */
Result handle_update_profile(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    const char *display_name = json_text(args, "display_name"); /* Đọc tên hiển thị mới từ JSON args. */
    if (display_name == NULL || strlen(display_name) > 100) {
        return BAD_REQUEST;
    }

    sqlite3_stmt *stmt = db_prepare("UPDATE users SET display_name = ? WHERE id = ?"); /* Chuẩn bị câu SQL UPDATE. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_text(stmt, 1, display_name, -1, SQLITE_TRANSIENT); /* Gán tên hiển thị mới vào `?` thứ 1 (SET display_name = ?). */
    sqlite3_bind_int64(stmt, 2, c->user_id);                        /* Gán ID user đang đăng nhập vào `?` thứ 2 (WHERE id = ?). */
    Result r = db_finish_write(stmt); /* Thực thi UPDATE và finalize statement. */
    if (r != RESULT_OK) {
        return r;
    }
    return handle_get_profile(c, data); /* Đọc lại từ DB để trả đúng cái đã lưu. */
}

/**
 * @brief CHANGE_PASSWORD {old_password, new_password}: các phiên khác vẫn đăng nhập bình thường.
 *
 * @param[in] c     Kết nối gửi lệnh.
 * @param[in] args  Tham số của lệnh.
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, FORBIDDEN nếu mật khẩu cũ sai, hoặc lỗi hệ thống.
 */
Result handle_change_password(Client *c, const cJSON *args) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    const char *old_password = json_text(args, "old_password"); /* Đọc mật khẩu cũ từ JSON args. */
    const char *new_password = json_text(args, "new_password"); /* Đọc mật khẩu mới từ JSON args. */
    if (!valid_password(old_password) || !valid_password(new_password)) { /* Kiểm cả hai mật khẩu dài 8..128B. */
        return BAD_REQUEST;
    }

    /* 1. Mật khẩu cũ phải đúng. Trả FORBIDDEN để phân biệt với "chưa đăng nhập". */
    Result r = check_password(c->user_id, old_password); /* Xác thực mật khẩu cũ với hash trong DB. */
    if (r == UNAUTHENTICATED) {
        return FORBIDDEN;
    }
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Mỗi lần đổi mật khẩu đều sinh salt mới. */
    uint8_t salt[SALT_LEN], hash[HASH_LEN];
    if (password_create(new_password, strlen(new_password), salt, hash) < 0) { /* Sinh salt mới + băm PBKDF2-SHA256. */
        return INTERNAL_ERROR;
    }

    /* 3. Lưu xuống DB. */
    sqlite3_stmt *stmt =
        db_prepare("UPDATE users SET salt = ?, password_hash = ?, iterations = ? WHERE id = ?"); /* Chuẩn bị UPDATE hash. */
    if (stmt == NULL) {
        return IO_ERROR;
    }
    sqlite3_bind_blob(stmt, 1, salt, SALT_LEN, SQLITE_TRANSIENT); /* Gán salt mới (16B) vào `?` thứ 1. */
    sqlite3_bind_blob(stmt, 2, hash, HASH_LEN, SQLITE_TRANSIENT); /* Gán hash mới (32B) vào `?` thứ 2. */
    sqlite3_bind_int(stmt, 3, HASH_ITERATIONS);                   /* Gán số vòng lặp PBKDF2 vào `?` thứ 3. */
    sqlite3_bind_int64(stmt, 4, c->user_id);                      /* Gán ID user vào `?` thứ 4 (WHERE id = ?). */
    return db_finish_write(stmt); /* Lưu salt/hash mới xuống DB và finalize statement. */
}
