#include "../server/copy/copy.h"
#include "../server/database/db.h"
#include "../server/io/io_multiplexing.h"
#include "../server/net/client.h"
#include "../server/permissions/acl.h"
#include "../server/protocol/command.h"
#include "../server/resources/locks.h"
#include "../server/resources/resource.h"
#include "../server/resources/storage.h"
#include <assert.h>
#include <netinet/in.h>
#include <openssl/sha.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t saw_usr1 = 0;

/* Ghi nhận tín hiệu ngắt select trong test, không làm thay đổi server loop. */
static void handle_usr1(int sig) { (void)sig; saw_usr1 = 1; }

/* Tạo 1 file test có blob thật trên đĩa và dòng metadata trong SQLite. */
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

    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_prepare_v2(
               db_handle(),
               "INSERT INTO resources(owner_id,parent_id,name,kind,size,storage_key,sha256) "
               "VALUES(1,?,?,'FILE',?,?,?)",
               -1, &stmt, NULL) == SQLITE_OK);
    sqlite3_bind_int64(stmt, 1, parent);
    sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)length);
    sqlite3_bind_text(stmt, 4, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, hex, -1, SQLITE_TRANSIENT);
    assert(sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return sqlite3_last_insert_rowid(db_handle());
}

/* Xóa một mục cùng mọi thứ bên trong, bằng đúng các hàm mà lệnh DELETE dùng. */
static Result delete_item(int64_t id) {
    TreeSnapshot *tree = malloc(sizeof(*tree));
    assert(tree != NULL);
    Result r = tree_snapshot(id, tree);
    if (r == RESULT_OK) r = resource_delete_tree(tree);
    free(tree);
    return r;
}

/* Kiểm thử cốt lõi Ngày 4: MOVE + cycle, BUSY, COPY file (binary, 0B, sai hash), DELETE và audit. */
int main(void) {
    int busy = 0;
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

    /* 1. MOVE & chống chu trình + BUSY lock trên cây. */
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

    assert(lock_acquire(source, LOCK_READ, 1) == RESULT_OK);
    assert(lock_busy_tree(folder, &busy) == RESULT_OK && busy == 1);
    lock_release(source, 1);

    /* 2. COPY file (từ chối người không quyền, copy binary độc lập, copy file 0 byte, chặn sai hash). */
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
    /* Reserve đích lỗi sau khi đã lấy read lock: COPY phải trả lại khóa nguồn. */
    assert(reservation_acquire(1, "binary", 2) == RESULT_OK);
    assert(copy_start(client, source, 1) == CONFLICT);
    assert(lock_busy_tree(source, &busy) == RESULT_OK && busy == 0);
    reservation_release(1, "binary", 2);
    assert(copy_start(client, source, 1) == RESULT_OK);
    int done = 0;
    int64_t copy_id = 0;
    assert(copy_step(client, &done, &copy_id) == RESULT_OK && !done);
    assert(sqlite3_get_autocommit(db_handle()) == 1);
    sqlite3_stmt *during = NULL;
    assert(sqlite3_prepare_v2(db_handle(),
                              "SELECT count(*) FROM resources WHERE parent_id=1 AND name='binary'",
                              -1, &during, NULL) == SQLITE_OK);
    assert(sqlite3_step(during) == SQLITE_ROW && sqlite3_column_int(during, 0) == 0);
    sqlite3_finalize(during);
    while (!done) {
        assert(copy_step(client, &done, &copy_id) == RESULT_OK);
    }
    copy_cleanup(client);

    Resource copied;
    assert(resource_get(copy_id, &copied) == RESULT_OK);
    assert(copied.owner_id == 1 && copied.parent_id == 1);
    assert(strcmp(copied.storage_key, original_key) != 0);
    assert(copied.size == sizeof(payload) && strcmp(copied.sha256, moved.sha256) == 0);
    /* RESPONSE không còn chỗ sau COMMIT: bản copy và audit OK vẫn được giữ. */
    client->send_len = BUFFER_CAP;
    assert(command_finish(client, "COPY", RESULT_OK, copy_id) == -1);
    client->send_len = 0;
    assert(resource_get(copy_id, &copied) == RESULT_OK);
    sqlite3_stmt *audit_copy = NULL;
    assert(sqlite3_prepare_v2(db_handle(),
                              "SELECT count(*) FROM audit_logs WHERE action='COPY' AND result='OK'",
                              -1, &audit_copy, NULL) == SQLITE_OK);
    assert(sqlite3_step(audit_copy) == SQLITE_ROW && sqlite3_column_int(audit_copy, 0) == 1);
    sqlite3_finalize(audit_copy);
    assert(copy_start(client, source, 1) == CONFLICT);

    /* Ép ghi temp lỗi bằng RLIMIT_FSIZE; không được publish metadata đích. */
    int64_t io_error_dir = 0;
    assert(resource_mkdir(1, 1, "io-error", &io_error_dir) == RESULT_OK);
    struct rlimit old_limit, small_limit;
    assert(getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    small_limit = old_limit;
    small_limit.rlim_cur = 0;
    void (*old_sig)(int) = signal(SIGXFSZ, SIG_IGN);
    assert(old_sig != SIG_ERR);
    assert(setrlimit(RLIMIT_FSIZE, &small_limit) == 0);
    assert(copy_start(client, source, io_error_dir) == RESULT_OK);
    done = 0;
    Result file_error = RESULT_OK;
    int64_t ignored_copy = 0;
    for (int step = 0; step < 8 && file_error == RESULT_OK && !done; ++step)
        file_error = copy_step(client, &done, &ignored_copy);
    assert(setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    assert(signal(SIGXFSZ, old_sig) != SIG_ERR);
    assert(file_error == IO_ERROR && !done);
    copy_cleanup(client);
    sqlite3_stmt *no_copy = NULL;
    assert(sqlite3_prepare_v2(db_handle(), "SELECT count(*) FROM resources WHERE parent_id=?",
                              -1, &no_copy, NULL) == SQLITE_OK);
    sqlite3_bind_int64(no_copy, 1, io_error_dir);
    assert(sqlite3_step(no_copy) == SQLITE_ROW && sqlite3_column_int(no_copy, 0) == 0);
    sqlite3_finalize(no_copy);
    assert(resource_reserve_name(io_error_dir, "binary", 2) == RESULT_OK);
    reservation_release(io_error_dir, "binary", 2);
    assert(delete_item(io_error_dir) == RESULT_OK);

    /* Ngắt slot giữa COPY phải nhả khóa/đặt chỗ, không publish file dở. */
    int64_t abort_dir = 0;
    assert(resource_mkdir(1, 1, "aborted", &abort_dir) == RESULT_OK);
    client->transfer = (struct Transfer *)1;
    assert(copy_start(client, source, abort_dir) == INVALID_STATE);
    client->transfer = NULL;
    assert(copy_start(client, source, abort_dir) == RESULT_OK);
    int64_t aborted_copy_id = 0;
    assert(copy_step(client, &done, &aborted_copy_id) == RESULT_OK);
    assert(lock_acquire(2, LOCK_READ, 1) == RESULT_OK);
    client_remove(0);
    assert(lock_busy_tree(2, &busy) == RESULT_OK && busy == 1); /* Cleanup slot 0 không nhả khóa của slot 1. */
    lock_release(2, 1);
    assert(resource_reserve_name(abort_dir, "binary", 2) == RESULT_OK);
    reservation_release(abort_dir, "binary", 2);
    sqlite3_stmt *check = NULL;
    assert(sqlite3_prepare_v2(db_handle(), "SELECT count(*) FROM resources WHERE parent_id=?",
                              -1, &check, NULL) == SQLITE_OK);
    sqlite3_bind_int64(check, 1, abort_dir);
    assert(sqlite3_step(check) == SQLITE_ROW && sqlite3_column_int(check, 0) == 0);
    sqlite3_finalize(check);
    assert(delete_item(abort_dir) == RESULT_OK);
    client->authenticated = 1;
    client->user_id = 1;
    client->root_id = 1;

    FILE *blob = NULL;
    assert(storage_open_blob(copied.storage_key, &blob) == RESULT_OK);
    unsigned char received[sizeof(payload)];
    assert(fread(received, 1, sizeof(received), blob) == sizeof(received));
    assert(memcmp(received, payload, sizeof(payload)) == 0);
    assert(fclose(blob) == 0);
    assert(resource_move(source, 1) == CONFLICT);

    /* Copy file 0 byte. */
    char empty_key[65];
    int64_t empty_id = create_file(folder, "empty", "", 0, empty_key);
    assert(copy_start(client, empty_id, 1) == RESULT_OK);
    done = 0;
    int64_t empty_copy = 0;
    while (!done) {
        assert(copy_step(client, &done, &empty_copy) == RESULT_OK);
    }
    copy_cleanup(client);
    assert(delete_item(empty_copy) == RESULT_OK);
    assert(delete_item(empty_id) == RESULT_OK);

    /* Copy file có SHA-256 sai -> INTEGRITY_ERROR và nhả lock/reservation. */
    char wrong_key[65];
    int64_t wrong_id = create_file(folder, "wrong-hash", payload, sizeof(payload), wrong_key);
    assert(sqlite3_exec(
               db_handle(),
               "UPDATE resources SET size=size+1 "
               "WHERE name='wrong-hash'",
               NULL, NULL, NULL) == SQLITE_OK);
    assert(copy_start(client, wrong_id, 1) == RESULT_OK);
    done = 0;
    int64_t ignored_id = 0;
    Result copy_res = RESULT_OK;
    while (copy_res == RESULT_OK && !done) {
        copy_res = copy_step(client, &done, &ignored_id);
    }
    assert(copy_res == INTEGRITY_ERROR);
    copy_cleanup(client);
    assert(resource_reserve_name(1, "wrong-hash", 2) == RESULT_OK);
    reservation_release(1, "wrong-hash", 2);
    assert(delete_item(wrong_id) == RESULT_OK);

    /* Blob nguồn là thư mục: fopen/fread lỗi, COPY không tạo metadata đích. */
    char read_key[65];
    int64_t read_id = create_file(folder, "read-error", payload, sizeof(payload), read_key);
    char read_path[128];
    snprintf(read_path, sizeof(read_path), "storage/blobs/%s.bin", read_key);
    assert(unlink(read_path) == 0);
    assert(mkdir(read_path, 0700) == 0);
    assert(copy_start(client, read_id, 1) == RESULT_OK);
    done = 0;
    Result read_error = RESULT_OK;
    for (int step = 0; step < 8 && read_error == RESULT_OK && !done; ++step)
        read_error = copy_step(client, &done, &ignored_id);
    assert((read_error == IO_ERROR || read_error == INTEGRITY_ERROR) && !done);
    copy_cleanup(client);
    assert(resource_reserve_name(1, "read-error", 2) == RESULT_OK);
    reservation_release(1, "read-error", 2);
    assert(rmdir(read_path) == 0);
    assert(delete_item(read_id) == RESULT_OK);

    /* 3. DELETE file/thư mục rỗng, chặn xóa root, kiểm tra audit_log. */
    assert(delete_item(copy_id) == RESULT_OK);
    assert(storage_open_blob(original_key, &blob) == RESULT_OK); /* Bản gốc vẫn nguyên vẹn. */
    assert(fclose(blob) == 0);

    assert(resource_move(source, 1) == RESULT_OK);
    assert(delete_item(folder) == RESULT_OK);
    assert(delete_item(1) == FORBIDDEN); /* Cấm xóa root. */

    assert(audit_log(1, "DELETE", copy_id, RESULT_OK, NULL) == RESULT_OK);
    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_prepare_v2(
               db_handle(), "SELECT count(*) FROM audit_logs WHERE action='DELETE' AND result='OK'",
               -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1);
    sqlite3_finalize(stmt);

    assert(delete_item(source) == RESULT_OK);

    /* SIGUSR1 ngắt select(); loop phải tiếp tục đến SIGTERM rồi thoát mã 0. */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0 && set_nonblocking(listener) == 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(listener, 1) == 0);
    struct sigaction act = {0}, old_act;
    act.sa_handler = handle_usr1;
    assert(sigemptyset(&act.sa_mask) == 0);
    assert(sigaction(SIGUSR1, &act, &old_act) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        struct timespec pause_time = {0, 50000000};
        nanosleep(&pause_time, NULL);
        kill(getppid(), SIGUSR1);
        nanosleep(&pause_time, NULL);
        kill(getppid(), SIGTERM);
        _exit(0);
    }
    assert(run_server_loop(listener) == 0 && saw_usr1);
    int child_status = 0;
    assert(waitpid(child, &child_status, 0) == child && WIFEXITED(child_status));
    assert(sigaction(SIGUSR1, &old_act, NULL) == 0);
    close(listener);
    db_close();
    assert(rmdir("storage/tmp") == 0);
    assert(rmdir("storage/blobs") == 0);
    assert(rmdir("storage") == 0);
    assert(chdir("/") == 0);
    assert(rmdir(directory) == 0);
    return 0;
}
