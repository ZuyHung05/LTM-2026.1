#include "tree.h"
#include "resource.h"
#include "../database/db.h"
#include <sqlite3.h>

/* Thêm một nút rồi duyệt con trong SQLite; dừng trước khi vượt giới hạn. */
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

/* Chụp toàn bộ cây nhỏ để kiểm quyền trước khi sửa và để COPY không bỏ sót con. */
Result tree_snapshot(int64_t root_id, TreeSnapshot *out) {
    if (out == NULL) return BAD_REQUEST;
    out->count = 0;
    return visit_node(root_id, -1, 1, out);
}
