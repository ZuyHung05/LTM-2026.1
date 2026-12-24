#include "../server/database/db.h"
#include "../server/resources/tree.h"
#include "../server/resources/resource.h"
#include "../server/resources/locks.h"
#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>

/* Tạo cây thật trong SQLite rồi kiểm snapshot và khóa cha/con. */
int main(void) {
    assert(db_open(":memory:", "database/schema.sql") == 0);
    assert(sqlite3_exec(db_handle(),
        "INSERT INTO users(id,username,salt,password_hash,iterations) "
        "VALUES(1,'a',X'01',X'02',1);"
        "INSERT INTO resources(id,owner_id,name,kind) VALUES(1,1,'root','DIR')",
        NULL, NULL, NULL) == SQLITE_OK);
    int64_t a, b, c;
    assert(resource_mkdir(1, 1, "a", &a) == RESULT_OK);
    assert(resource_mkdir(1, a, "b", &b) == RESULT_OK);
    assert(resource_mkdir(1, 1, "c", &c) == RESULT_OK);
    TreeSnapshot *tree = malloc(sizeof(*tree));
    assert(tree != NULL);
    assert(tree_snapshot(1, tree) == RESULT_OK);
    assert(tree->count == 4);
    assert(tree->entries[0].resource.id == 1 && tree->entries[0].parent_index == -1);
    assert(tree->entries[1].resource.id == a && tree->entries[1].parent_index == 0);
    assert(tree->entries[2].resource.id == b && tree->entries[2].parent_index == 1);
    assert(tree->entries[3].resource.id == c && tree->entries[3].parent_index == 0);
    assert(lock_acquire(a, LOCK_READ, 0) == RESULT_OK);
    assert(lock_acquire(b, LOCK_READ, 1) == RESULT_OK);
    assert(lock_acquire(b, LOCK_WRITE, 2) == BUSY);
    assert(lock_acquire(1, LOCK_WRITE, 2) == BUSY);
    assert(reservation_acquire(b, "new", 2) == BUSY);
    assert(reservation_acquire(c, "new", 2) == RESULT_OK);
    int busy = 0;
    assert(reservation_busy_tree_checked(1, &busy) == RESULT_OK && busy);
    lock_release_client(0);
    lock_release_client(1);
    lock_release_client(2);

    /* Một cây quá TREE_MAX node phải bị từ chối trước khi caller sửa metadata. */
    char overflow_sql[256];
    snprintf(overflow_sql, sizeof(overflow_sql),
             "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<%d) "
             "INSERT INTO resources(owner_id,parent_id,name,kind) "
             "SELECT 1,1,'extra'||x,'DIR' FROM n",
             TREE_MAX - 2);
    assert(sqlite3_exec(db_handle(), overflow_sql, NULL, NULL, NULL) == SQLITE_OK);
    assert(tree_snapshot(1, tree) == TOO_LARGE);
    assert(tree->count == TREE_MAX);

    /* Khi quan hệ cha/con bị mất, bản checked báo lỗi thay vì coi là rảnh. */
    assert(lock_acquire(b, LOCK_READ, 0) == RESULT_OK);
    assert(sqlite3_exec(db_handle(), "PRAGMA foreign_keys=OFF", NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_stmt *remove_stmt = NULL;
    assert(sqlite3_prepare_v2(db_handle(), "DELETE FROM resources WHERE id=?", -1,
                              &remove_stmt, NULL) == SQLITE_OK);
    assert(sqlite3_bind_int64(remove_stmt, 1, b) == SQLITE_OK);
    assert(sqlite3_step(remove_stmt) == SQLITE_DONE);
    sqlite3_finalize(remove_stmt);
    assert(sqlite3_exec(db_handle(), "PRAGMA foreign_keys=ON", NULL, NULL, NULL) == SQLITE_OK);
    assert(lock_busy_tree_checked(1, &busy) == NOT_FOUND);
    lock_release_client(0);
    free(tree);
    db_close();
    return 0;
}
