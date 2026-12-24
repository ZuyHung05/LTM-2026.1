#include "search.h"
#include "../database/db.h"
#include <sqlite3.h>
#include <string.h>

/**
 * @brief Chuyển từ khóa tìm kiếm thành mẫu SQLite `LIKE` literal (escape `%`, `_`, `\`).
 *
 * @param[in]  query  Chuỗi cần tìm (độ dài 1..255 byte).
 * @param[out] out    Bộ đệm 514 byte nhận mẫu `%...%` đã escape (thuộc caller).
 * @return RESULT_OK nếu hợp lệ; BAD_REQUEST nếu độ dài ngoài 1..255.
 */
static Result like_pattern(const char *query, char out[514]) {
    size_t n = strlen(query);
    if (n < 1 || n > 255) return BAD_REQUEST;
    size_t pos = 0;
    out[pos++] = '%';
    for (size_t i = 0; i < n; ++i) {
        if (query[i] == '%' || query[i] == '_' || query[i] == '\\') out[pos++] = '\\';
        out[pos++] = query[i];
    }
    out[pos++] = '%';
    out[pos] = '\0';
    return RESULT_OK;
}

/**
 * @brief Truy vấn một trang ứng viên cho SEARCH, LIST_SHARED hoặc LIST_PUBLIC theo cursor.
 *
 * Dùng kỹ thuật `LIMIT limit + 1` để biết còn trang sau; `*next_after_id` ghi ID ứng viên cuối
 * đã xét (kể cả khi bị callback bỏ qua do ACL) hoặc 0 nếu đã quét hết.
 *
 * @param[in]     mode           Chế độ tìm (`SEARCH_NAME`, `SEARCH_SHARED`, `SEARCH_PUBLIC`).
 * @param[in]     user_id        ID người dùng đang tìm (dùng cho `SEARCH_SHARED`).
 * @param[in]     query          Từ khóa tìm kiếm (chỉ dùng khi `SEARCH_NAME`).
 * @param[in]     after_id       Con trỏ ID bắt đầu (chỉ lấy `id > after_id`).
 * @param[in]     limit          Số ứng viên tối đa xét trong trang (1..50).
 * @param[in]     visit          Callback xử lý và lọc từng ứng viên.
 * @param[in,out] context        Ngữ cảnh truyền thẳng vào `visit`.
 * @param[out]    next_after_id  Nhận cursor cho trang tiếp theo hoặc 0 nếu hết (thuộc caller).
 * @return RESULT_OK nếu hoàn tất trang; BAD_REQUEST nếu tham số sai; IO_ERROR hoặc mã lỗi từ `visit`.
 */
Result resource_search(SearchMode mode, int64_t user_id, const char *query,
                       int64_t after_id, int limit, SearchVisit visit, void *context,
                       int64_t *next_after_id) {
    if (next_after_id == NULL || visit == NULL || limit < 1 || limit > 50 || after_id < 0)
        return BAD_REQUEST;
    *next_after_id = 0;

    const char *sql_name = "SELECT id FROM resources WHERE parent_id IS NOT NULL "
                           "AND name LIKE ? ESCAPE '\\' AND id>? ORDER BY id LIMIT ?";
    const char *sql_shared = "SELECT r.id FROM resources r JOIN acl a ON a.resource_id=r.id "
                             "WHERE r.parent_id IS NOT NULL AND r.visibility='SHARED' "
                             "AND r.owner_id<>? AND a.user_id=? AND r.id>? "
                             "ORDER BY r.id LIMIT ?";
    const char *sql_public = "SELECT id FROM resources WHERE parent_id IS NOT NULL "
                             "AND visibility='PUBLIC' AND id>? ORDER BY id LIMIT ?";
    const char *sql = sql_name;
    if (mode == SEARCH_SHARED) sql = sql_shared;
    if (mode == SEARCH_PUBLIC) sql = sql_public;
    if (mode != SEARCH_NAME && mode != SEARCH_SHARED && mode != SEARCH_PUBLIC) return BAD_REQUEST;

    char pattern[514];
    if (mode == SEARCH_NAME) {
        Result r = like_pattern(query, pattern);
        if (r != RESULT_OK) return r;
    }

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), sql, -1, &stmt, NULL) != SQLITE_OK) return IO_ERROR;
    int col = 1;
    if (mode == SEARCH_NAME) sqlite3_bind_text(stmt, col++, pattern, -1, SQLITE_TRANSIENT);
    if (mode == SEARCH_SHARED) {
        sqlite3_bind_int64(stmt, col++, user_id);
        sqlite3_bind_int64(stmt, col++, user_id);
    }
    sqlite3_bind_int64(stmt, col++, after_id);
    sqlite3_bind_int(stmt, col, limit + 1);

    Result r = RESULT_OK;
    int count = 0;
    int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == limit) break;
        int64_t id = sqlite3_column_int64(stmt, 0);
        Resource item;
        r = resource_get(id, &item);
        if (r != RESULT_OK) break;
        r = visit(&item, context);
        if (r != RESULT_OK) break;
        *next_after_id = id;
        count++;
    }
    if (r == RESULT_OK && step == SQLITE_DONE) *next_after_id = 0;
    if (r == RESULT_OK && step != SQLITE_DONE && step != SQLITE_ROW) r = IO_ERROR;
    sqlite3_finalize(stmt);
    return r;
}
