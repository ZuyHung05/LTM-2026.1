#include "db.h"
#include <stdio.h>
#include <stdlib.h>

/*
 * Biến lưu kết nối SQLite dùng chung cho toàn bộ server.
 * Vì server chạy trong 1 thread duy nhất (event loop select), chỉ cần mở 1 kết nối
 * lúc khởi động rồi các module khác (auth, resource, audit...) dùng chung kết nối này.
 */
static sqlite3 *connection = NULL;

/**
 * @brief Đọc toàn bộ nội dung file schema.sql vào một chuỗi C kết thúc bằng '\0'.
 *
 * [Caller]: Hàm db_open() bên dưới gọi khi phát hiện file DB mới chưa có bảng nào.
 *           Sau khi chạy xong các câu CREATE TABLE, db_open() sẽ gọi free() để giải phóng chuỗi này.
 *
 * @param[in] path Đường dẫn tới file schema.sql.
 * @return Con trỏ chuỗi chứa nội dung SQL (caller phải free), hoặc NULL nếu đọc lỗi.
 */
static char *read_schema(const char *path) {
    /* Bước 1: Mở file schema.sql ở chế độ đọc nhị phân ("rb") để đo đúng kích thước byte. */
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }

    /* Bước 2: Đưa con trỏ file xuống cuối để lấy tổng số byte (ftell), rồi quay về đầu file. */
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    if (size < 0) {
        fclose(file);
        return NULL;
    }

    /* Bước 3: Cấp phát vùng nhớ vừa đủ nội dung file + 1 byte cuối cho ký tự kết thúc '\0'. */
    char *sql = malloc((size_t)size + 1);
    if (sql == NULL) {
        fclose(file);
        return NULL;
    }

    /* Bước 4: Đọc toàn bộ file vào mảng `sql`, đóng file ngay rồi thêm '\0' ở cuối chuỗi. */
    size_t bytes_read = fread(sql, 1, (size_t)size, file);
    fclose(file);
    if (bytes_read != (size_t)size) {
        free(sql);
        return NULL;
    }
    sql[size] = '\0';
    return sql;
}

/**
 * @brief Kiểm tra xem trong file DB đã có sẵn bảng `users` hay chưa.
 *
 * [Caller]: Hàm db_open() gọi để phân biệt 2 trường hợp:
 *           - Đã có bảng (trả về 1): server đang khởi động lại trên DB cũ -> giữ nguyên dữ liệu.
 *           - Chưa có bảng (trả về 0): file DB mới tinh -> cần chạy schema.sql để tạo các bảng.
 *
 * @return 1 nếu đã có bảng `users`, 0 nếu chưa có, -1 nếu truy vấn lỗi.
 */
static int db_has_users_table(void) {
    /* sqlite_master là bảng hệ thống của SQLite lưu danh sách mọi bảng hiện có trong DB. */
    const char *sql = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'";
    sqlite3_stmt *stmt = NULL;

    /* Biên dịch câu SQL thành statement (`-1` nghĩa là tự tính độ dài chuỗi sql). */
    if (sqlite3_prepare_v2(connection, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    /* Chạy truy vấn: SQLITE_ROW = tìm thấy bảng; SQLITE_DONE = không có dòng nào (DB rỗng). */
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt); /* Luôn giải phóng statement sau khi dùng xong. */

    if (step == SQLITE_ROW) {
        return 1;
    }
    if (step == SQLITE_DONE) {
        return 0;
    }
    return -1;
}

/**
 * @brief Mở file SQLite khi server khởi động; nếu là DB mới thì chạy schema.sql để tạo bảng.
 *
 * [Caller]: Hàm main() trong server/main.c gọi 1 lần duy nhất trước khi vào vòng lặp select().
 *           Nếu hàm trả về -1, main() sẽ đóng socket lắng nghe và dừng server luôn.
 *
 * @param[in] path        Đường dẫn file database (ví dụ "file_server.db" hoặc ":memory:").
 * @param[in] schema_path Đường dẫn tới file schema.sql.
 * @return 0 nếu mở/khởi tạo DB thành công, -1 nếu có lỗi.
 */
int db_open(const char *path, const char *schema_path) {
    /* Bước 1: Mở file DB. Nếu file chưa tồn tại trên đĩa, SQLite sẽ tự tạo file mới rỗng. */
    if (sqlite3_open(path, &connection) != SQLITE_OK) {
        fprintf(stderr, "Khong mo duoc SQLite: %s\n", sqlite3_errmsg(connection));
        db_close();
        return -1;
    }

    /* Bước 2: Bật kiểm tra khóa ngoại (SQLite mặc định TẮT tính năng này mỗi lần mở kết nối mới). */
    if (sqlite3_exec(connection, "PRAGMA foreign_keys = ON", NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "Khong bat duoc foreign_keys: %s\n", sqlite3_errmsg(connection));
        db_close();
        return -1;
    }

    /* Bước 3: Kiểm tra bảng `users` đã tồn tại chưa. */
    int exists = db_has_users_table();
    if (exists < 0) {
        db_close();
        return -1;
    }
    if (exists == 1) {
        /* DB đã được tạo ở lần chạy trước -> giữ nguyên toàn bộ tài khoản/dữ liệu cũ và dùng luôn. */
        return 0;
    }

    /* Bước 4: DB mới chưa có bảng -> đọc file schema.sql rồi chạy 1 lần để tạo tất cả các bảng. */
    char *schema = read_schema(schema_path);
    if (schema == NULL) {
        fprintf(stderr, "Khong doc duoc file schema: %s\n", schema_path);
        db_close();
        return -1;
    }

    /* sqlite3_exec() có thể chạy liên tiếp nhiều câu CREATE TABLE/INDEX có trong chuỗi `schema`. */
    int rc = sqlite3_exec(connection, schema, NULL, NULL, NULL);
    free(schema); /* Giải phóng chuỗi SQL ngay sau khi chạy xong. */

    if (rc != SQLITE_OK) {
        fprintf(stderr, "Tao bang tu schema.sql that bai: %s\n", sqlite3_errmsg(connection));
        db_close();
        return -1;
    }
    return 0;
}

/**
 * @brief Trả về con trỏ kết nối SQLite đang mở.
 *
 * [Caller]: Các module auth.c, resource.c, acl.c, audit.c gọi hàm này mỗi khi cần truy vấn DB.
 *           Caller chỉ MƯỢN con trỏ để dùng, KHÔNG được tự gọi sqlite3_close() lên con trỏ này.
 */
sqlite3 *db_handle(void) { return connection; }

/**
 * @brief Đóng kết nối SQLite và đưa biến `connection` về NULL.
 *
 * [Caller]: Hàm main() gọi sau khi vòng lặp select() kết thúc (lúc tắt server),
 *           hoặc db_open() tự gọi để dọn dẹp khi khởi tạo bị lỗi.
 */
void db_close(void) {
    if (connection != NULL) {
        sqlite3_close(connection);
        connection = NULL;
    }
}
