#include "../server/copy/copy.h"
#include "../server/database/db.h"
#include "../server/net/client.h"
#include "../server/permissions/acl.h"
#include "../server/resources/locks.h"
#include "../server/resources/resource.h"
#include "../server/resources/storage.h"
#include "../server/utils/audit.h"
#include <assert.h>
#include <openssl/sha.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/**
 * @brief Tạo file test có blob thật và metadata SQLite.
 * @param[in] parent ID thư mục cha.
 * @param[in] name Tên file test.
 * @param[in] bytes Nội dung binary.
 * @param[in] length Số byte nội dung.
 * @param[out] key Storage key của blob.
 * @return ID resource mới; assertion dừng test nếu thao tác lỗi.
 */
static int64_t create_file(int64_t parent, const char *name, const void *bytes, size_t length,
                           char key[65]) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(bytes, length, digest);
    char hex[65];
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(digest); i++) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    hex[64] = '\0';
    char temp[64];
    FILE *file = NULL;
    assert(storage_make_temp(temp, sizeof(temp), &file) == RESULT_OK);
    assert(fwrite(bytes, 1, length, file) == length);
    assert(fclose(file) == 0);
    assert(storage_new_key(key) == RESULT_OK);
    assert(storage_commit_temp(temp, key) == RESULT_OK);
    sqlite3_stmt *statement = NULL;
    assert(sqlite3_prepare_v2(
               db_handle(),
               "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
               "VALUES(1,?,?,'FILE',?,?,?)",
               -1, &statement, NULL) == SQLITE_OK);
    sqlite3_bind_int64(statement, 1, parent);
    sqlite3_bind_text(statement, 2, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 3, length);
    sqlite3_bind_text(statement, 4, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, hex, -1, SQLITE_TRANSIENT);
    assert(sqlite3_step(statement) == SQLITE_DONE);
    sqlite3_finalize(statement);
    return sqlite3_last_insert_rowid(db_handle());
}

/**
 * @brief Kiểm MOVE, COPY theo chunk, DELETE và audit với dữ liệu thật trong tmp.
 * @return 0 nếu các assertion qua; abort khi hành vi sai.
 */
int main(void) {
    assert(db_open(":memory:", "database/schema.sql") == 0);
    assert(sqlite3_exec(db_handle(),
                        "INSERT INTO users(id,username,salt,password_hash,iterations) "
                        "VALUES(1,'a',X'01',X'02',1),(2,'b',X'01',X'02',1);"
                        "INSERT INTO resources(id,owner_id,name,kind) "
                        "VALUES(1,1,'root','DIR'),(2,2,'root','DIR')",
                        NULL, NULL, NULL) == SQLITE_OK);
    char directory[] = "/tmp/it4062-day4-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    assert(chdir(directory) == 0);
    assert(storage_init() == RESULT_OK);
    int64_t folder = 0;
    assert(resource_mkdir(1, 1, "folder", &folder) == RESULT_OK);
    const unsigned char payload[] = {0, 1, '\n', 255};
    char original_key[65];
    int64_t source = create_file(1, "binary", payload, sizeof(payload), original_key);
    assert(resource_move(folder, folder) == BAD_REQUEST);
    assert(resource_move(source, folder) == RESULT_OK);
    Resource moved;
    assert(resource_get(source, &moved) == RESULT_OK);
    assert(moved.parent_id == folder && strcmp(moved.storage_key, original_key) == 0);
    assert(acl_can(2, source, ACTION_READ) == FORBIDDEN);
    int busy = 0;
    assert(lock_acquire(source, LOCK_READ, 1) == RESULT_OK);
    assert(lock_busy_tree_checked(folder, &busy) == RESULT_OK && busy);
    lock_release(source, 1);

    clients_init();
    Client *other_client = &clients[1];
    other_client->authenticated = 1;
    other_client->user_id = 2;
    other_client->root_id = 2;
    assert(copy_start(other_client, source, 2) == FORBIDDEN);
    Client *client = &clients[0];
    client->authenticated = 1;
    client->user_id = 1;
    client->root_id = 1;
    assert(copy_start(client, source, 1) == RESULT_OK);
    int done = 0;
    int64_t copy_id = 0;
    while (!done) {
        assert(copy_step(client, &done, &copy_id) == RESULT_OK);
    }
    copy_cleanup(client);
    Resource copied;
    assert(resource_get(copy_id, &copied) == RESULT_OK);
    assert(copied.owner_id == 1 && copied.parent_id == 1);
    assert(strcmp(copied.storage_key, original_key) != 0);
    assert(copied.size == sizeof(payload) && strcmp(copied.sha256, moved.sha256) == 0);
    assert(copy_start(client, source, 1) == CONFLICT);
    assert(lock_acquire(source, LOCK_WRITE, 2) == RESULT_OK);
    lock_release(source, 2);
    FILE *blob = NULL;
    assert(storage_open_blob(copied.storage_key, &blob) == RESULT_OK);
    unsigned char received[sizeof(payload)];
    assert(fread(received, 1, sizeof(received), blob) == sizeof(received));
    assert(memcmp(received, payload, sizeof(payload)) == 0);
    assert(fclose(blob) == 0);
    assert(resource_move(source, 1) == CONFLICT);
    char empty_key[65];
    int64_t empty_id = create_file(folder, "empty", "", 0, empty_key);
    assert(copy_start(client, empty_id, 1) == RESULT_OK);
    done = 0;
    int64_t empty_copy = 0;
    while (!done) {
        assert(copy_step(client, &done, &empty_copy) == RESULT_OK);
    }
    copy_cleanup(client);
    Resource empty_resource;
    assert(resource_get(empty_copy, &empty_resource) == RESULT_OK);
    assert(empty_resource.size == 0 && strcmp(empty_resource.storage_key, empty_key) != 0);
    int empty_pending = 0;
    assert(resource_delete(empty_copy, &empty_pending) == RESULT_OK);
    assert(resource_delete(empty_id, &empty_pending) == RESULT_OK);
    char wrong_key[65];
    int64_t wrong_id = create_file(folder, "wrong-hash", payload, sizeof(payload), wrong_key);
    assert(sqlite3_exec(db_handle(),
        "UPDATE resources SET sha256='0000000000000000000000000000000000000000000000000000000000000000' "
        "WHERE name='wrong-hash'", NULL,NULL,NULL) == SQLITE_OK);
    assert(copy_start(client, wrong_id, 1) == RESULT_OK);
    done = 0;
    int64_t ignored_id = 0;
    Result copy_result = RESULT_OK;
    while (copy_result == RESULT_OK && !done) {
        copy_result = copy_step(client, &done, &ignored_id);
    }
    assert(copy_result == INTEGRITY_ERROR);
    copy_cleanup(client);
    assert(resource_reserve_name(1, "wrong-hash", 2) == RESULT_OK);
    reservation_release(1, "wrong-hash", 2);
    assert(lock_acquire(wrong_id, LOCK_WRITE, 2) == RESULT_OK);
    lock_release(wrong_id, 2);
    assert(resource_delete(wrong_id, &empty_pending) == RESULT_OK);
    int pending = 0;
    assert(resource_delete(copy_id, &pending) == RESULT_OK && !pending);
    assert(storage_open_blob(original_key, &blob) == RESULT_OK);
    assert(fclose(blob) == 0);
    assert(sqlite3_exec(db_handle(),
                        "CREATE TRIGGER block_delete BEFORE DELETE ON resources "
                        "WHEN OLD.id > 2 BEGIN SELECT RAISE(ABORT,'blocked'); END",
                        NULL, NULL, NULL) == SQLITE_OK);
    assert(resource_delete(source, &pending) == IO_ERROR);
    assert(storage_open_blob(original_key, &blob) == RESULT_OK);
    assert(fclose(blob) == 0);
    assert(sqlite3_exec(db_handle(), "DROP TRIGGER block_delete", NULL, NULL, NULL) == SQLITE_OK);
    assert(resource_delete(folder, &pending) == CONFLICT);
    assert(resource_move(source, 1) == RESULT_OK);
    assert(resource_delete(folder, &pending) == RESULT_OK);
    assert(storage_trash_blob(original_key) == RESULT_OK);
    assert(storage_recover_trash() == RESULT_OK);
    assert(storage_open_blob(original_key, &blob) == RESULT_OK);
    assert(fclose(blob) == 0);
    assert(resource_delete(1, &pending) == FORBIDDEN);
    assert(audit_log(1, "DELETE", copy_id, "OK", NULL) == RESULT_OK);
    assert(sqlite3_exec(db_handle(),
        "CREATE TRIGGER block_audit BEFORE INSERT ON audit_logs "
        "BEGIN SELECT RAISE(ABORT,'audit blocked'); END", NULL,NULL,NULL) == SQLITE_OK);
    assert(audit_log(1, "DELETE", copy_id, "OK", NULL) == IO_ERROR);
    assert(sqlite3_exec(db_handle(), "DROP TRIGGER block_audit", NULL,NULL,NULL) == SQLITE_OK);
    sqlite3_stmt *statement = NULL;
    assert(sqlite3_prepare_v2(
               db_handle(), "SELECT count(*) FROM audit_logs WHERE action='DELETE' AND result='OK'",
               -1, &statement, NULL) == SQLITE_OK);
    assert(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 1);
    sqlite3_finalize(statement);
    assert(resource_delete(source, &pending) == RESULT_OK);
    char orphan_path[96];
    snprintf(orphan_path, sizeof(orphan_path), "storage/trash/%s.bin", original_key);
    FILE *orphan = fopen(orphan_path, "wb");
    assert(orphan != NULL && fclose(orphan) == 0);
    assert(storage_recover_trash() == RESULT_OK);
    assert(access(orphan_path, F_OK) != 0);
    db_close();
    assert(rmdir("storage/tmp") == 0);
    assert(rmdir("storage/blobs") == 0);
    assert(rmdir("storage/trash") == 0);
    assert(rmdir("storage") == 0);
    assert(chdir("/") == 0);
    assert(rmdir(directory) == 0);
    return 0;
}
