#include "tree.h"
#include "resource.h"
#include "../database/db.h"
#include <sqlite3.h>

/**
 * @brief Duyệt đệ quy DFS một nút và các con trong SQLite theo thứ tự cha trước con.
 *
 * Dừng ngay và trả `TOO_LARGE` trước khi vượt `TREE_DEPTH_MAX` hoặc `TREE_MAX`.
 *
 * @param[in]     id            ID tài nguyên hiện tại cần nạp vào snapshot.
 * @param[in]     parent_index  Chỉ số nút cha trong `out->entries` (-1 ở gốc).
 * @param[in]     depth         Độ sâu hiện tại (bắt đầu từ 1 ở gốc).
 * @param[in,out] out           Snapshot tích lũy các mục đã duyệt (thuộc caller, cấp trên heap).
 * @return RESULT_OK khi duyệt xong nhánh; TOO_LARGE khi vượt giới hạn; NOT_FOUND hoặc IO_ERROR khi lỗi DB.
 */
static Result visit_node(int64_t id, int parent_index, int depth, TreeSnapshot *out) {
    if (depth > TREE_DEPTH_MAX || out->count >= TREE_MAX) return TOO_LARGE;

    int index = out->count;
    Result r = resource_get(id, &out->entries[index].resource);
    if (r != RESULT_OK) return r;
    out->entries[index].parent_index = parent_index;
    out->count++;
    if (out->entries[index].resource.kind != RESOURCE_DIR) return RESULT_OK;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_handle(), "SELECT id FROM resources WHERE parent_id=? ORDER BY id",
                           -1, &stmt, NULL) != SQLITE_OK) return IO_ERROR;
    sqlite3_bind_int64(stmt, 1, id);
    int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        r = visit_node(sqlite3_column_int64(stmt, 0), index, depth + 1, out);
        if (r != RESULT_OK) break;
    }
    if (r == RESULT_OK && step != SQLITE_DONE) r = IO_ERROR;
    sqlite3_finalize(stmt);
    return r;
}

/**
 * @brief Chụp toàn bộ cây con bắt đầu từ `root_id` theo thứ tự cha trước con.
 *
 * Caller phải cấp phát `out` trên heap (`malloc`) vì kích thước struct lớn theo `TREE_MAX`.
 *
 * @param[in]  root_id  ID tài nguyên gốc cần chụp cây.
 * @param[out] out      Vùng nhớ nhận snapshot cây (thuộc caller).
 * @return RESULT_OK khi chụp đủ; BAD_REQUEST nếu `out == NULL`; TOO_LARGE, NOT_FOUND hoặc IO_ERROR.
 */
Result tree_snapshot(int64_t root_id, TreeSnapshot *out) {
    if (out == NULL) return BAD_REQUEST;
    out->count = 0;
    return visit_node(root_id, -1, 1, out);
}
