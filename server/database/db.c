#include "db.h"
#include <stdio.h>
#include <stdlib.h>

/* 1 kết nối SQLite dùng chung cho toàn bộ server (single-thread). */
static sqlite3 *conn = NULL;

/* Đọc toàn bộ file schema.sql vào chuỗi C (caller tự free). */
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
    fclose(f);
    buf[n] = '\0';
    return buf;
}

/* Kiểm tra bảng `users` đã có trong DB chưa (1 = đã có, 0 = DB mới). */
static int has_users_table(void) {
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'";
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    int found = (sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);
    return found;
}

/* Mở SQLite; nếu là DB mới chưa có bảng thì chạy schema.sql để tạo bảng. */
int db_open(const char *path, const char *schema_path) {
    if (sqlite3_open(path, &conn) != SQLITE_OK) {
        fprintf(stderr, "SQLite open error: %s\n", sqlite3_errmsg(conn));
        db_close();
        return -1;
    }

    /* Bật khóa ngoại (SQLite mặc định tắt mỗi lần mở kết nối mới). */
    sqlite3_exec(conn, "PRAGMA foreign_keys = ON", NULL, NULL, NULL);

    /* Nếu bảng users đã có (server restart trên DB cũ) -> dùng luôn. */
    if (has_users_table() == 1) {
        return 0;
    }

    /* DB mới -> đọc và chạy schema.sql tạo 4 bảng. */
    char *schema = read_file_text(schema_path);
    if (schema == NULL) {
        fprintf(stderr, "Cannot read schema: %s\n", schema_path);
        db_close();
        return -1;
    }

    int rc = sqlite3_exec(conn, schema, NULL, NULL, NULL);
    free(schema);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Schema init error: %s\n", sqlite3_errmsg(conn));
        db_close();
        return -1;
    }
    return 0;
}

/* Trả về kết nối SQLite đang mở cho auth/resource/acl/audit dùng chung. */
sqlite3 *db_handle(void) { return conn; }

/* Đóng kết nối SQLite khi tắt server. */
void db_close(void) {
    if (conn != NULL) {
        sqlite3_close(conn);
        conn = NULL;
    }
}
