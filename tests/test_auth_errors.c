#include "../server/auth/auth.h"
#include "../server/database/db.h"
#include <assert.h>
#include <sqlite3.h>
#include <stddef.h>

/* Ép BEGIN thất bại để REGISTER không tạo user/root hoặc trả profile thành công. */
int main(void) {
    assert(db_open(":memory:", "database/schema.sql") == 0);
    sqlite3 *db = db_handle();
    assert(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK);

    Profile profile = {0};
    assert(auth_register("beginfail", "password123", &profile) == IO_ERROR);
    assert(profile.id == 0 && profile.root_id == 0);
    assert(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK);

    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT count(*) FROM users", -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    assert(sqlite3_column_int(stmt, 0) == 0);
    sqlite3_finalize(stmt);
    db_close();
    return 0;
}
