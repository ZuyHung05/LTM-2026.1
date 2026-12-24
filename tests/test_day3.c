#include "../server/database/db.h"
#include "../server/permissions/acl.h"
#include "../server/resources/locks.h"
#include "../server/resources/resource.h"
#include <assert.h>
#include <sqlite3.h>
#include <string.h>

/* Kiểm tương tác SQLite resource/ACL/reservation/lock không cần server TCP.
 * Đầu vào không có; trả 0 khi tất cả assertion qua, abort khi sai. */
int main(void) {
    int busy = 0;
    assert(db_open(":memory:", "../server/database/schema.sql") == 0);
    sqlite3 *db = db_handle();
    /* Bước 1: tạo hai user/root như trạng thái sau REGISTER. */
    assert(sqlite3_exec(db,
                        "INSERT INTO users(id,username,salt,password_hash,iterations) "
                        "VALUES(1,'a',X'01',X'02',1),(2,'b',X'01',X'02',1); INSERT INTO "
                        "resources(id,owner_id,name,kind) "
                        "VALUES(1,1,'root','DIR'),(2,2,'root','DIR')",
                        NULL, NULL, NULL) == SQLITE_OK);
    int64_t dir = 0;
    assert(resource_mkdir(1, 1, "Thư mục", &dir) == RESULT_OK);
    assert(resource_mkdir(1, 1, "Thư mục", &dir) == CONFLICT);
    assert(acl_can(2, dir, ACTION_TRAVERSE) == FORBIDDEN);
    /* Bước 2: public chỉ cho đọc/duyệt, shared dùng đúng ACL row. */
    sqlite3_stmt *s = NULL;
    assert(sqlite3_prepare_v2(db, "UPDATE resources SET visibility='PUBLIC' WHERE id=?", -1, &s,
                              NULL) == SQLITE_OK);
    sqlite3_bind_int64(s, 1, dir);
    assert(sqlite3_step(s) == SQLITE_DONE);
    sqlite3_finalize(s);
    assert(acl_can(2, dir, ACTION_TRAVERSE) == RESULT_OK);
    assert(acl_can(2, dir, ACTION_CREATE) == FORBIDDEN);
    /* Owner của item dưới thư mục người khác phải có x trên cha. */
    int64_t foreign_child = 0;
    assert(resource_mkdir(1, 2, "foreign child", &foreign_child) == RESULT_OK);
    assert(acl_can(1, foreign_child, ACTION_TRAVERSE) == FORBIDDEN);
    assert(sqlite3_exec(db,
                        "UPDATE resources SET visibility='SHARED' WHERE id=2;"
                        "INSERT INTO acl(resource_id,user_id,permissions) VALUES(2,1,1)",
                        NULL, NULL, NULL) == SQLITE_OK);
    assert(acl_can(1, foreign_child, ACTION_TRAVERSE) == RESULT_OK);
    assert(sqlite3_exec(db, "DELETE FROM acl WHERE resource_id=2 AND user_id=1", NULL, NULL,
                        NULL) == SQLITE_OK);
    assert(acl_can(1, foreign_child, ACTION_TRAVERSE) == FORBIDDEN);
    assert(sqlite3_exec(db,
                        "UPDATE resources SET visibility='SHARED' WHERE owner_id=1 AND "
                        "parent_id=1; INSERT INTO acl(resource_id,user_id,permissions) "
                        "SELECT id,2,5 FROM resources WHERE owner_id=1 AND parent_id=1",
                        NULL, NULL, NULL) == SQLITE_OK);
    assert(acl_can(2, dir, ACTION_LIST) == RESULT_OK);
    assert(acl_can(2, dir, ACTION_CREATE) == FORBIDDEN);
    /* Bước 3: reservation và lock chặn hai client cùng đích. */
    assert(resource_reserve_name(1, "new", 0) == RESULT_OK);
    assert(resource_reserve_name(1, "new", 1) == CONFLICT);
    assert(lock_acquire(dir, LOCK_READ, 0) == RESULT_OK);
    assert(lock_acquire(dir, LOCK_READ, 1) == RESULT_OK);
    assert(lock_acquire(dir, LOCK_WRITE, 2) == BUSY);
    assert(lock_busy_tree(1, &busy) == RESULT_OK && busy);
    lock_release_client(0);
    lock_release_client(1);
    assert(lock_busy_tree(1, &busy) == RESULT_OK && !busy);
    assert(resource_reserve_name(1, "new", 1) == RESULT_OK);
    lock_release_client(1);
    db_close();
    return 0;
}
