#include "db.h"
#include <stdio.h>
#include <stdlib.h>

static sqlite3 *connection;

/**
 * @brief đọc file schema nhỏ vào một chuỗi có byte NUL kết thúc.
 * Đầu vào: path thuộc caller, trỏ đến file SQL cần đọc.
 * Đầu ra: con trỏ thuộc caller và phải free; NULL khi mở/đọc/cấp phát lỗi.
 * Hàm luôn đóng FILE trước khi trả, không sửa file SQL.
 * @param[in] path đường dẫn thuộc caller.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
static char *read_schema(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }

    /* Schema giới hạn 1 MiB để tránh cấp phát tùy ý khi chọn nhầm file. */
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0 || size > 1024 * 1024 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }

    char *sql = malloc((size_t)size + 1);
    if (sql == NULL) {
        fclose(file);
        return NULL;
    }
    size_t bytes_read = fread(sql, 1, (size_t)size, file);
    int read_failed = ferror(file);
    fclose(file);
    if (read_failed || bytes_read != (size_t)size) {
        free(sql);
        return NULL;
    }
    sql[size] = '\0';
    return sql;
}

/**
 * @brief mở DB và tạo schema phiên bản 1 nếu DB hoàn toàn rỗng.
 * Đầu vào: path của DB và schema_path của file SQL, đều thuộc caller.
 * Đầu ra: 0 thành công, -1 khi mở/kiểm tra/tạo schema lỗi.
 * Thành công module giữ một connection đến db_close; lỗi tự đóng connection.
 * @param[in] path đường dẫn thuộc caller.
 * @param[in] schema_path đường dẫn schema SQL.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
int db_open(const char *path, const char *schema_path) {
    if (connection != NULL) {
        return -1;
    }
    if (sqlite3_open(path, &connection) != SQLITE_OK) {
        goto fail;
    }
    sqlite3_busy_timeout(connection, 100);
    if (sqlite3_exec(connection, "PRAGMA foreign_keys=ON", NULL, NULL, NULL) != SQLITE_OK) {
        goto fail;
    }

    /* DB cũ phải đúng version; không tự áp schema lên cấu trúc chưa biết. */
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(connection, "PRAGMA user_version", -1, &statement, NULL) != SQLITE_OK) {
        goto fail;
    }
    int step = sqlite3_step(statement);
    int version = -1;
    if (step == SQLITE_ROW) {
        version = sqlite3_column_int(statement, 0);
    }
    sqlite3_finalize(statement);
    statement = NULL;

    if (version == 1) {
        const char *check_tables = "SELECT count(*) FROM sqlite_master "
                                   "WHERE type='table' AND name IN "
                                   "('users','resources','acl','audit_logs')";
        if (sqlite3_prepare_v2(connection, check_tables, -1, &statement, NULL) != SQLITE_OK) {
            goto fail;
        }
        step = sqlite3_step(statement);
        int valid = step == SQLITE_ROW && sqlite3_column_int(statement, 0) == 4;
        sqlite3_finalize(statement);
        if (!valid) {
            goto fail;
        }
        return 0;
    }
    if (version != 0) {
        goto fail;
    }

    /* Version 0 chỉ được khởi tạo khi DB chưa có bảng ứng dụng. */
    const char *count_tables = "SELECT count(*) FROM sqlite_master "
                               "WHERE type='table' AND name NOT LIKE 'sqlite_%'";
    if (sqlite3_prepare_v2(connection, count_tables, -1, &statement, NULL) != SQLITE_OK) {
        goto fail;
    }
    step = sqlite3_step(statement);
    int empty = step == SQLITE_ROW && sqlite3_column_int(statement, 0) == 0;
    sqlite3_finalize(statement);
    if (!empty) {
        goto fail;
    }

    char *schema = read_schema(schema_path);
    if (schema == NULL) {
        goto fail;
    }
    int success = sqlite3_exec(connection, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
    if (success) {
        success = sqlite3_exec(connection, schema, NULL, NULL, NULL) == SQLITE_OK;
    }
    if (success) {
        success = sqlite3_exec(connection, "PRAGMA user_version=1", NULL, NULL, NULL) == SQLITE_OK;
    }
    if (success) {
        success = sqlite3_exec(connection, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
    }
    if (!success) {
        sqlite3_exec(connection, "ROLLBACK", NULL, NULL, NULL);
    }
    free(schema);
    if (success) {
        return 0;
    }

fail:
    if (connection != NULL) {
        fprintf(stderr, "SQLite init failed: %s\n", sqlite3_errmsg(connection));
        sqlite3_close(connection);
        connection = NULL;
    }
    return -1;
}

/**
 * @brief cho auth module mượn connection đang mở.
 * Đầu vào: không có; chỉ gọi sau db_open thành công.
 * Đầu ra: con trỏ mượn, không được sqlite3_close ở caller.
 * @return Giá trị và các trường hợp lỗi được nêu trong mô tả ở trên.
 */
sqlite3 *db_handle(void) { return connection; }

/**
 * @brief đóng connection do module sở hữu sau khi các client đã dọn.
 * Đầu vào/đầu ra: không có; gọi lặp lại khi connection NULL cũng an toàn.
 */
void db_close(void) {
    if (connection != NULL) {
        sqlite3_close(connection);
    }
    connection = NULL;
}
