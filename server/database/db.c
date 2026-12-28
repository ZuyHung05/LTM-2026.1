#include "db.h"
#include <stdio.h>
#include <stdlib.h>

/* 1 kết nối SQLite dùng chung cho toàn bộ server (single-thread). */
static sqlite3 *conn = NULL;

/**
 * @brief Đọc toàn bộ nội dung tệp văn bản vào vùng nhớ heap kết thúc bằng `'\0'`.
 *
 * @param[in] path  Đường dẫn tới tệp cần đọc (vd: `database/schema.sql`).
 * @return Con trỏ chuỗi mới cấp phát (caller tự `free`), hoặc NULL nếu mở/đọc lỗi.
 */
static char *read_file_text(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len < 0) {
        fclose(f);
        return NULL;
    }

    char *buf = malloc((size_t)len + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)len, f);
    int failed = ferror(f) || n != (size_t)len;
    if (fclose(f) != 0) failed = 1;
    if (failed) { free(buf); return NULL; }
    buf[n] = '\0';
    return buf;
}

/**
 * @brief Kiểm tra bảng `users` đã tồn tại trong cơ sở dữ liệu SQLite hiện tại chưa.
 *
 * @return 1 nếu bảng đã tồn tại; 0 nếu là DB mới; -1 nếu truy vấn SQLite lỗi.
 */
static int has_users_table(void) {
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'";
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, NULL) != SQLITE_OK) { /* Biên dịch câu SELECT kiểm tra bảng users. */
        return -1;
    }
    int step = sqlite3_step(stmt); /* Chạy SELECT xem có trả về dòng nào không. */
    int found = -1;
    if (step == SQLITE_ROW) {
        found = 1;
    } else if (step == SQLITE_DONE) {
        found = 0;
    }
    sqlite3_finalize(stmt); /* Hủy statement sau khi kiểm tra xong. */
    return found;
}

/**
 * @brief Bổ sung cột `public_permissions` cho DB cũ (nếu chưa có) để tương thích ngược.
 *
 * @return 0 nếu cột đã có hoặc thêm thành công; -1 nếu SQLite lỗi.
 */
static int ensure_public_permissions_column(void) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(conn, "SELECT public_permissions FROM resources LIMIT 0", -1, &stmt,
                           NULL) == SQLITE_OK) {
        sqlite3_finalize(stmt);
        return 0;
    }
    const char *migrate =
        "ALTER TABLE resources ADD COLUMN public_permissions INTEGER NOT NULL DEFAULT 0 "
        "CHECK(public_permissions BETWEEN 0 AND 7);"
        "UPDATE resources SET public_permissions = CASE WHEN kind = 'DIR' THEN 5 ELSE 4 END "
        "WHERE visibility = 'PUBLIC' AND public_permissions = 0;";
    if (sqlite3_exec(conn, migrate, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "DB migration error: %s\n", sqlite3_errmsg(conn));
        return -1;
    }
    return 0;
}

/**
 * @brief Mở kết nối SQLite dùng chung, bật `PRAGMA foreign_keys = ON` và nạp schema nếu DB mới.
 *
 * @param[in] path         Đường dẫn file DB SQLite (hoặc `":memory:"`).
 * @param[in] schema_path  Đường dẫn file `schema.sql` để khởi tạo khi DB chưa có bảng.
 * @return 0 nếu mở và sẵn sàng thành công; -1 nếu mở DB, bật FK hoặc chạy schema thất bại.
 */
int db_open(const char *path, const char *schema_path) {
    if (sqlite3_open(path, &conn) != SQLITE_OK) { /* Mở (hoặc tạo mới) file database SQLite. */
        fprintf(stderr, "SQLite open error: %s\n", sqlite3_errmsg(conn));
        db_close();
        return -1;
    }

    /* Bật khóa ngoại (SQLite mặc định tắt mỗi lần mở kết nối mới). */
    if (sqlite3_exec(conn, "PRAGMA foreign_keys = ON", NULL, NULL, NULL) != SQLITE_OK) { /* Chạy lệnh PRAGMA bật ràng buộc khóa ngoại. */
        db_close();
        return -1;
    }

    /* Nếu bảng users đã có (server restart trên DB cũ) -> tự nâng cấp cột nếu thiếu rồi dùng luôn. */
    int has_users = has_users_table(); /* Kiểm tra bảng users đã tồn tại trong sqlite_master chưa. */
    if (has_users < 0) { db_close(); return -1; }
    if (has_users == 1) {
        if (ensure_public_permissions_column() != 0) {
            db_close();
            return -1;
        }
        return 0;
    }

    /* DB mới -> đọc và chạy schema.sql tạo 4 bảng. */
    char *schema = read_file_text(schema_path); /* Đọc toàn bộ file schema.sql vào vùng nhớ heap. */
    if (schema == NULL) {
        fprintf(stderr, "Cannot read schema: %s\n", schema_path);
        db_close(); /* Đóng kết nối SQLite trước khi trả lỗi. */
        return -1;
    }

    int rc = sqlite3_exec(conn, schema, NULL, NULL, NULL); /* Chạy toàn bộ script SQL trong schema.sql để tạo bảng. */
    free(schema);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Schema init error: %s\n", sqlite3_errmsg(conn));
        db_close(); /* Đóng kết nối SQLite khi nạp schema thất bại. */
        return -1;
    }
    return 0;
}

/**
 * @brief Trả về con trỏ kết nối SQLite dùng chung cho toàn bộ các module nghiệp vụ.
 *
 * @return Con trỏ `sqlite3*` đang mở (thuộc quyền quản lý của `db.c`), hoặc NULL nếu chưa mở.
 */
sqlite3 *db_handle(void) { return conn; }

/**
 * @brief Đóng kết nối SQLite dùng chung và đặt lại con trỏ về NULL.
 */
void db_close(void) {
    if (conn != NULL) {
        sqlite3_close(conn); /* Đóng kết nối SQLite và giải phóng tài nguyên DB. */
        conn = NULL;
    }
}

/**
 * @brief Biên dịch câu lệnh SQL dùng kết nối SQLite chung của server.
 *
 * Caller sở hữu statement trả về và phải gọi `sqlite3_finalize()` (hoặc `db_finish_write()`).
 *
 * @param[in] sql  Câu lệnh SQL kết thúc `'\0'`.
 * @return Con trỏ `sqlite3_stmt*` khi biên dịch thành công; NULL nếu lỗi (đã in stderr).
 */
sqlite3_stmt *db_prepare(const char *sql) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, NULL) != SQLITE_OK) { /* Dịch chuỗi SQL thành statement sẵn sàng bind/chạy. */
        fprintf(stderr, "SQLite prepare error: %s\n", sqlite3_errmsg(conn));
        return NULL;
    }
    return stmt;
}

/**
 * @brief Thực thi một câu ghi SQLite đơn (INSERT/UPDATE/DELETE) rồi luôn giải phóng `stmt`.
 *
 * Hàm tiếp nhận quyền sở hữu `stmt` và tự gọi `sqlite3_finalize(stmt)` trên mọi nhánh.
 *
 * @param[in] stmt  Statement đã bind đủ tham số (không được NULL).
 * @return RESULT_OK nếu `SQLITE_DONE`; CONFLICT nếu vi phạm ràng buộc; IO_ERROR nếu lỗi khác.
 */
Result db_finish_write(sqlite3_stmt *stmt) {
    int step = sqlite3_step(stmt); /* Thực thi câu INSERT/UPDATE/DELETE đã bind đủ tham số. */
    sqlite3_finalize(stmt);        /* Luôn hủy statement sau khi chạy xong (kể cả khi lỗi). */
    if (step == SQLITE_DONE) return RESULT_OK;
    if (step == SQLITE_CONSTRAINT) return CONFLICT;
    return IO_ERROR;
}

/**
 * @brief Mở transaction SQLite.
 *
 * Dùng khi một thao tác cần nhiều câu ghi, ví dụ REGISTER vừa thêm user vừa thêm thư mục root.
 *
 * @return RESULT_OK nếu mở được; IO_ERROR nếu SQLite lỗi.
 */
Result db_begin(void) {
    if (sqlite3_exec(conn, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) { /* Bắt đầu transaction SQLite. */
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief Kết thúc transaction theo kết quả của các câu ghi trước đó.
 *
 * Nhờ hàm này, chỗ nào gặp lỗi giữa transaction chỉ cần viết `return db_end(IO_ERROR);`.
 *
 * @param[in] r  Kết quả của các câu ghi trong transaction.
 * @return RESULT_OK nếu đã COMMIT; ngược lại là mã lỗi `r`, hoặc IO_ERROR nếu COMMIT lỗi.
 */
Result db_end(Result r) {
    /* Mọi câu ghi đều tốt thì lưu thật xuống file DB. */
    if (r == RESULT_OK && sqlite3_exec(conn, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) { /* Lưu vĩnh viễn mọi thay đổi xuống DB. */
        r = IO_ERROR;
    }
    /* Có lỗi ở bất kỳ bước nào thì bỏ hết, DB trở lại như trước BEGIN. */
    if (r != RESULT_OK) {
        sqlite3_exec(conn, "ROLLBACK", NULL, NULL, NULL); /* Hoàn tác toàn bộ các câu ghi từ lúc BEGIN. */
    }
    return r;
}
