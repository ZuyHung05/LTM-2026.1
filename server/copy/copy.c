#include "copy.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/storage.h"
#include "../resources/tree.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Một job giữ snapshot nhỏ; nội dung file luôn đọc/ghi từng khúc 64 KiB. */
struct CopyJob {
    TreeSnapshot *tree;
    char (*keys)[65];
    int64_t *new_ids;
    FILE *src_file, *tmp_file;
    int index, client_id, committed;
    int64_t dest_id;
    uint64_t copied;
    char tmp_path[64];
};

/**
 * @brief Dọn sạch toàn bộ tài nguyên của `c->copy_job` (file, temp, blob chưa publish, lock, đặt chỗ).
 *
 * An toàn khi gọi nếu `c == NULL` hoặc `c->copy_job == NULL`; đặt `c->copy_job = NULL` sau khi giải phóng.
 *
 * @param[in,out] c  Kết nối client sở hữu `copy_job`.
 */
void copy_cleanup(Client *c) {
    if (c == NULL || c->copy_job == NULL) return;
    struct CopyJob *job = c->copy_job;
    if (job->src_file) fclose(job->src_file);
    if (job->tmp_file) fclose(job->tmp_file);
    if (job->tmp_path[0]) storage_remove_temp(job->tmp_path);
    if (!job->committed && job->keys != NULL && job->tree != NULL) {
        for (int i = 0; i < job->tree->count; ++i) {
            if (job->keys[i][0]) storage_remove_blob(job->keys[i]);
        }
    }
    if (job->tree != NULL) {
        lock_release(job->tree->entries[0].resource.id, job->client_id);
        reservation_release(job->dest_id, job->tree->entries[0].resource.name, job->client_id);
    }
    free(job->tree);
    free(job->keys);
    free(job->new_ids);
    free(job);
    c->copy_job = NULL;
}

/**
 * @brief Cấp phát bộ đệm job, chụp snapshot cây, kiểm quyền đọc từng mục, khóa nguồn và đặt chỗ đích.
 *
 * Caller gắn sẵn `c->copy_job` trước khi gọi; nếu hàm trả lỗi, caller gọi `copy_cleanup(c)`.
 *
 * @param[in,out] c          Kết nối client đang khởi tạo `copy_job`.
 * @param[in]     source_id  ID file hoặc thư mục nguồn cần sao chép.
 * @param[in]     name       Tên gốc cần đặt chỗ trong thư mục đích `job->dest_id`.
 * @return RESULT_OK nếu sẵn sàng chạy; FORBIDDEN, BUSY, CONFLICT, TOO_LARGE, NOT_FOUND hoặc IO_ERROR.
 */
static Result prepare_job(Client *c, int64_t source_id, const char *name) {
    struct CopyJob *job = c->copy_job;
    job->tree = calloc(1, sizeof(*job->tree));
    job->keys = calloc(TREE_MAX, sizeof(*job->keys));
    job->new_ids = calloc(TREE_MAX, sizeof(*job->new_ids));
    if (job->tree == NULL || job->keys == NULL || job->new_ids == NULL) return IO_ERROR;

    Result r = tree_snapshot(source_id, job->tree);
    if (r != RESULT_OK) return r;
    for (int i = 0; i < job->tree->count; ++i) {
        const Resource *item = &job->tree->entries[i].resource;
        Action action = (item->kind == RESOURCE_DIR) ? ACTION_LIST : ACTION_COPY;
        r = acl_can(c->user_id, item->id, action);
        if (r != RESULT_OK) return r;
    }
    r = lock_acquire(source_id, LOCK_READ, job->client_id);
    if (r != RESULT_OK) return r;
    return resource_reserve_name(job->dest_id, name, job->client_id);
}

/**
 * @brief Kiểm tra quyền toàn cây, giữ khóa đọc nguồn, đặt chỗ đích và khởi tạo `CopyJob`.
 *
 * Cấm sao chép vào chính mình hoặc con cháu (`BAD_REQUEST`). Nếu bất kỳ bước nào lỗi sẽ
 * giải phóng toàn bộ bộ nhớ/lock đã giữ và không gán `c->copy_job`.
 *
 * @param[in,out] c               Kết nối client yêu cầu COPY (được gán `c->copy_job` khi thành công).
 * @param[in]     source_id       ID file hoặc thư mục nguồn.
 * @param[in]     destination_id  ID thư mục cha đích.
 * @return RESULT_OK khi khởi tạo xong; INVALID_STATE, BAD_REQUEST, NOT_FOUND, FORBIDDEN,
 *         BUSY, CONFLICT, TOO_LARGE hoặc IO_ERROR.
 */
Result copy_start(Client *c, int64_t source_id, int64_t destination_id) {
    if (c->copy_job != NULL || c->transfer != NULL) return INVALID_STATE;
    Resource src, dst;
    Result r = resource_get(source_id, &src);
    if (r != RESULT_OK) return r;
    r = resource_get(destination_id, &dst);
    if (r != RESULT_OK) return r;
    if (dst.kind != RESOURCE_DIR) return BAD_REQUEST;
    int inside = 0;
    r = resource_is_descendant(destination_id, source_id, &inside);
    if (r != RESULT_OK) return r;
    if (inside) return BAD_REQUEST;
    r = acl_can(c->user_id, destination_id, ACTION_CREATE);
    if (r != RESULT_OK) return r;

    /* Gắn job vào client ngay: từ đây mọi lỗi chỉ cần gọi copy_cleanup(c). */
    struct CopyJob *job = calloc(1, sizeof(*job));
    if (job == NULL) return IO_ERROR;
    c->copy_job = job;
    job->dest_id = destination_id;
    job->client_id = (int)(c - clients);
    r = prepare_job(c, source_id, src.name);
    if (r != RESULT_OK) copy_cleanup(c);
    return r;
}

/**
 * @brief Mở blob nguồn và tạo tệp tạm mới cho tệp hiện tại trong job COPY.
 *
 * Khi trả lỗi, caller vẫn giữ `job` để gọi `copy_cleanup()` dọn sạch tài nguyên đã mở.
 *
 * @param[in,out] job   Trạng thái `CopyJob` đang chạy.
 * @param[in]     item  Metadata tệp nguồn cần sao chép.
 * @return RESULT_OK nếu mở xong; NOT_FOUND hoặc IO_ERROR nếu lỗi đĩa.
 */
static Result open_file(struct CopyJob *job, const Resource *item) {
    Result r = storage_open_blob(item->storage_key, &job->src_file);
    if (r != RESULT_OK) return r;
    r = storage_make_temp(job->tmp_path, sizeof(job->tmp_path), &job->tmp_file);
    if (r != RESULT_OK) return r;
    job->copied = 0;
    return RESULT_OK;
}

/**
 * @brief Hoàn tất một tệp vừa sao chép: đối chiếu tổng số byte rồi commit temp thành blob riêng.
 *
 * COPY nội bộ chỉ kiểm tra số byte đã sao chép (SHA-256 giữ từ metadata nguồn).
 *
 * @param[in,out] job   Trạng thái `CopyJob` hiện tại (tăng `job->index` khi xong).
 * @param[in]     item  Metadata tệp nguồn để đối chiếu kích thước `item->size`.
 * @return RESULT_OK khi hoàn tất; INTEGRITY_ERROR nếu lỗi đọc hoặc lệch số byte; IO_ERROR nếu lỗi đóng/rename file.
 */
static Result finish_file(struct CopyJob *job, const Resource *item) {
    if (ferror(job->src_file) || job->copied != item->size) return INTEGRITY_ERROR;
    int close_src = fclose(job->src_file);
    job->src_file = NULL;
    int close_tmp = fclose(job->tmp_file);
    job->tmp_file = NULL;
    if (close_src != 0 || close_tmp != 0) return IO_ERROR;
    Result r = storage_new_key(job->keys[job->index]);
    if (r != RESULT_OK) return r;
    r = storage_commit_temp(job->tmp_path, job->keys[job->index]);
    if (r != RESULT_OK) return r;
    job->tmp_path[0] = '\0';
    job->index++;
    return RESULT_OK;
}

/**
 * @brief Xuất bản toàn bộ metadata cây đã sao chép (cha trước con, `PRIVATE`, owner là người copy) trong 1 transaction.
 *
 * @param[in,out] c           Kết nối client sở hữu `copy_job` (đánh dấu `job->committed = 1` khi COMMIT xong).
 * @param[out]    created_id  Nhận ID nút gốc mới tạo trong đích (thuộc caller).
 * @return RESULT_OK khi COMMIT thành công; CONFLICT hoặc IO_ERROR (đã ROLLBACK) khi lỗi SQLite.
 */
static Result publish_tree(Client *c, int64_t *created_id) {
    struct CopyJob *job = c->copy_job;
    sqlite3 *db = db_handle();
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return IO_ERROR;
    const char *sql = "INSERT INTO resources(owner_id,parent_id,name,kind,visibility,size,storage_key,sha256) "
                      "VALUES(?,?,?,?,'PRIVATE',?,?,?)";
    sqlite3_stmt *stmt = db_prepare(sql);
    if (stmt == NULL) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return IO_ERROR;
    }
    Result r = RESULT_OK;
    for (int i = 0; i < job->tree->count; ++i) {
        TreeEntry *entry = &job->tree->entries[i];
        Resource *src = &entry->resource;
        int64_t parent = entry->parent_index < 0 ? job->dest_id : job->new_ids[entry->parent_index];
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_int64(stmt, 1, c->user_id);
        sqlite3_bind_int64(stmt, 2, parent);
        sqlite3_bind_text(stmt, 3, src->name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, src->kind == RESOURCE_DIR ? "DIR" : "FILE", -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 5, src->kind == RESOURCE_FILE ? (sqlite3_int64)src->size : 0);
        if (src->kind == RESOURCE_FILE) {
            sqlite3_bind_text(stmt, 6, job->keys[i], -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 7, src->sha256, -1, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 6);
            sqlite3_bind_null(stmt, 7);
        }
        int step = sqlite3_step(stmt);
        if (step != SQLITE_DONE) {
            r = step == SQLITE_CONSTRAINT ? CONFLICT : IO_ERROR;
            break;
        }
        job->new_ids[i] = sqlite3_last_insert_rowid(db);
    }
    sqlite3_finalize(stmt);
    if (r == RESULT_OK && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) r = IO_ERROR;
    if (r != RESULT_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return r;
    }
    job->committed = 1;
    *created_id = job->new_ids[0];
    return RESULT_OK;
}

/**
 * @brief Tiến thêm tối đa 1 bước sao chép (1 khúc 64 KiB, 1 thư mục hoặc publish cuối) mỗi lượt `select()`.
 *
 * @param[in,out] c           Kết nối client đang có `copy_job`.
 * @param[out]    done        Nhận 1 khi cả cây đã publish xong, ngược lại 0 (thuộc caller).
 * @param[out]    created_id  Nhận ID nút gốc mới tạo khi `*done == 1`, ngược lại 0 (thuộc caller).
 * @return RESULT_OK nếu bước hiện tại thành công; INVALID_STATE, INTEGRITY_ERROR, CONFLICT hoặc IO_ERROR.
 */
Result copy_step(Client *c, int *done, int64_t *created_id) {
    struct CopyJob *job = c->copy_job;
    if (job == NULL) return INVALID_STATE;
    *done = 0;
    *created_id = 0;
    if (job->index == job->tree->count) {
        Result r = publish_tree(c, created_id);
        if (r == RESULT_OK) *done = 1;
        return r;
    }
    Resource *item = &job->tree->entries[job->index].resource;
    if (item->kind == RESOURCE_DIR) {
        job->index++;
        return RESULT_OK;
    }
    if (job->src_file == NULL) return open_file(job, item);
    unsigned char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), job->src_file);
    if (n > 0) {
        if (fwrite(buf, 1, n, job->tmp_file) != n) return IO_ERROR;
        job->copied += n;
        return RESULT_OK;
    }
    return finish_file(job, item);
}
