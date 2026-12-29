/*
 * Lệnh COPY. Server chỉ có một luồng, nên nếu copy một mạch file 10 GB thì mọi client khác phải chờ.
 * Vì vậy COPY được chia thành nhiều bước nhỏ, mỗi lượt select() làm một bước:
 *
 *   copy_start: kiểm quyền, khóa nguồn, giữ tên ở đích
 *   copy_step:  mở file -> chép từng 64 KiB -> xong file -> ... -> publish_tree ghi cả cây vào DB
 *
 * Người dùng chỉ thấy bản copy sau bước cuối; lỗi giữa chừng thì không để lại gì.
 */
#include "copy.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Trạng thái của một lần COPY đang chạy. */
struct CopyJob {
    TreeSnapshot *tree; /* Danh sách mọi mục cần copy, cha đứng trước con. */
    char (*keys)[65];   /* keys[i]: tên file mới trên đĩa của mục thứ i. */
    int64_t *new_ids;   /* new_ids[i]: ID mới trong DB của mục thứ i. */

    int index;       /* Đang copy tới mục thứ mấy. */
    FILE *src_file;  /* File nguồn đang đọc; NULL nếu chưa mở. */
    FILE *tmp_file;  /* File tạm đang ghi. */
    char tmp_path[64];
    uint64_t copied; /* Số byte đã chép của file hiện tại. */

    int64_t dest_id; /* Thư mục đích. */
    int client_id;   /* Vị trí client trong mảng clients, để nhả khóa. */
    int committed;   /* 1 khi đã ghi vào DB, từ đó không được xóa các file mới nữa. */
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

    /* 1. Đóng file đang mở, xóa file tạm và các file mới nếu chưa kịp ghi vào DB. */
    if (job->src_file) fclose(job->src_file);
    if (job->tmp_file) fclose(job->tmp_file);
    if (job->tmp_path[0]) storage_remove_temp(job->tmp_path); /* Xóa tệp tạm đang copy dở khỏi storage/tmp/. */
    if (!job->committed && job->keys != NULL && job->tree != NULL) {
        for (int i = 0; i < job->tree->count; ++i) {
            if (job->keys[i][0]) storage_remove_blob(job->keys[i]); /* Xóa các blob mới tạo khi chưa commit DB. */
        }
    }
    /* 2. Nhả khóa nguồn và tên đã giữ ở đích. */
    if (job->tree != NULL) {
        lock_release(job->tree->entries[0].resource.id, job->client_id); /* Mở khóa đọc LOCK_READ trên cây nguồn. */
        reservation_release(job->dest_id, job->tree->entries[0].resource.name, job->client_id); /* Nhả giữ tên ở thư mục đích. */
    }
    /* 3. Giải phóng bộ nhớ. */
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

    /* 1. Chụp cây và kiểm quyền đọc từng mục; thiếu một mục thì từ chối cả lệnh. */
    Result r = tree_snapshot(source_id, job->tree); /* Duyệt DFS chụp toàn bộ cây nguồn (cha trước con). */
    if (r != RESULT_OK) return r;
    for (int i = 0; i < job->tree->count; ++i) {
        const Resource *item = &job->tree->entries[i].resource;
        Action action = ACTION_COPY;
        if (item->kind == RESOURCE_DIR) {
            action = ACTION_LIST;
        }
        r = acl_can(c->user_id, item->id, action); /* Kiểm quyền đọc/liệt kê từng nút trong cây nguồn. */
        if (r != RESULT_OK) return r;
    }

    /* 2. Khóa đọc nguồn: trong lúc copy không ai xóa hay đổi tên được. Rồi giữ tên ở đích. */
    r = lock_acquire(source_id, LOCK_READ, job->client_id); /* Gắn khóa đọc lên nguồn để chặn xóa/sửa giữa chừng. */
    if (r != RESULT_OK) return r;
    return resource_reserve_name(job->dest_id, name, job->client_id); /* Kiểm trùng DB và đặt chỗ tên ở thư mục đích. */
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

    /* 1. Nguồn phải tồn tại, đích phải là thư mục. */
    Resource src, dst;
    Result r = resource_get(source_id, &src); /* Đọc metadata file/thư mục nguồn. */
    if (r != RESULT_OK) return r;
    r = resource_get(destination_id, &dst);   /* Đọc metadata thư mục đích. */
    if (r != RESULT_OK) return r;
    if (dst.kind != RESOURCE_DIR) return BAD_REQUEST;

    /* 2. Không copy thư mục vào bên trong chính nó; phải được ghi vào đích. */
    int inside = 0;
    r = resource_is_descendant(destination_id, source_id, &inside); /* Chặn copy thư mục vào chính con cháu của nó. */
    if (r != RESULT_OK) return r;
    if (inside) return BAD_REQUEST;
    r = acl_can(c->user_id, destination_id, ACTION_CREATE); /* Kiểm quyền tạo mới (w+x) trên thư mục đích. */
    if (r != RESULT_OK) return r;

    /* 3. Gắn job vào client ngay: từ đây mọi lỗi chỉ cần gọi copy_cleanup(c). */
    struct CopyJob *job = calloc(1, sizeof(*job));
    if (job == NULL) return IO_ERROR;
    c->copy_job = job;
    job->dest_id = destination_id;
    job->client_id = (int)(c - clients);
    r = prepare_job(c, source_id, src.name); /* Chụp cây, kiểm quyền toàn cây, khóa nguồn và đặt chỗ tên đích. */
    if (r != RESULT_OK) copy_cleanup(c);     /* Dọn sạch bộ nhớ/khóa nếu chuẩn bị thất bại. */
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
    Result r = storage_open_blob(item->storage_key, &job->src_file); /* Mở file blob nguồn ở chế độ đọc "rb". */
    if (r != RESULT_OK) return r;
    r = storage_make_temp(job->tmp_path, sizeof(job->tmp_path), &job->tmp_file); /* Tạo file tạm mới trong storage/tmp/. */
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
    Result r = storage_new_key(job->keys[job->index]); /* Sinh khóa lưu trữ ngẫu nhiên 64 hex cho bản copy. */
    if (r != RESULT_OK) return r;
    r = storage_commit_temp(job->tmp_path, job->keys[job->index]); /* Đổi tên file tạm sang storage/blobs/<key>.bin. */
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

    /* 1. Mọi file đã nằm trên đĩa, giờ thêm các dòng vào DB trong một transaction. */
    Result r = db_begin(); /* Mở transaction SQLite xuất bản nguyên tử cả cây copy. */
    if (r != RESULT_OK) {
        return r;
    }
    for (int i = 0; i < job->tree->count; ++i) {
        const TreeEntry *entry = &job->tree->entries[i];
        const Resource *src = &entry->resource;

        /* 2. Tìm cha mới: gốc nằm trong thư mục đích, còn lại nằm trong bản copy của cha cũ.
         *    Cha đứng trước con nên lúc này new_ids của cha chắc chắn đã có. */
        int64_t parent_id = job->dest_id;
        if (entry->parent_index >= 0) {
            parent_id = job->new_ids[entry->parent_index];
        }

        /* 3. Bản copy thuộc về người copy và mặc định PRIVATE. */
        sqlite3_stmt *stmt = db_prepare("INSERT INTO resources(owner_id, parent_id, name, kind, " /* Ghi 1 nút mới vào DB. */
                                        "size, storage_key, sha256) VALUES(?, ?, ?, ?, ?, ?, ?)");
        if (stmt == NULL) {
            return db_end(IO_ERROR); /* ROLLBACK toàn bộ cây. */
        }
        sqlite3_bind_int64(stmt, 1, c->user_id);                          /* Gán chủ bản copy vào `?` thứ 1 (owner_id). */
        sqlite3_bind_int64(stmt, 2, parent_id);                           /* Gán thư mục cha mới vào `?` thứ 2 (parent_id). */
        sqlite3_bind_text(stmt, 3, src->name, -1, SQLITE_TRANSIENT);      /* Gán tên file/thư mục vào `?` thứ 3 (name). */
        if (src->kind == RESOURCE_DIR) {
            sqlite3_bind_text(stmt, 4, "DIR", -1, SQLITE_STATIC);         /* Gán loại "DIR" vào `?` thứ 4 (kind). */
            sqlite3_bind_int64(stmt, 5, 0); /* Thư mục không có file: cột 6, 7 để NULL. */
        } else {
            sqlite3_bind_text(stmt, 4, "FILE", -1, SQLITE_STATIC);        /* Gán loại "FILE" vào `?` thứ 4 (kind). */
            sqlite3_bind_int64(stmt, 5, (sqlite3_int64)src->size);        /* Gán kích thước byte vào `?` thứ 5 (size). */
            sqlite3_bind_text(stmt, 6, job->keys[i], -1, SQLITE_TRANSIENT); /* Gán storage_key blob mới vào `?` thứ 6. */
            sqlite3_bind_text(stmt, 7, src->sha256, -1, SQLITE_TRANSIENT);  /* Gán mã SHA-256 vào `?` thứ 7. */
        }
        r = db_finish_write(stmt); /* Thực thi INSERT và tự finalize statement. */
        if (r != RESULT_OK) {
            return db_end(r); /* ROLLBACK toàn bộ transaction nếu lỗi. */
        }
        job->new_ids[i] = sqlite3_last_insert_rowid(db_handle()); /* Lưu lại ID tự tăng vừa sinh cho nút thứ i. */
    }
    r = db_end(RESULT_OK); /* COMMIT toàn bộ cây mới xuống SQLite. */
    if (r != RESULT_OK) {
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

    /*
     * 1. Đã copy hết các file trên đĩa: gọi publish_tree() ghi cả cây vào SQLite trong 1 transaction:
     *    - BEGIN transaction (lỗi giữa chừng thì ROLLBACK sạch, không để cây copy dở).
     *    - Duyệt cha -> con theo thứ tự snapshot: gốc gắn vào dest_id, con gắn vào new_ids[cha].
     *    - INSERT từng nút (owner = người copy, visibility mặc định PRIVATE; DIR thì size=0/key=NULL,
     *      FILE thì gắn storage_key blob mới vừa copy + giữ sha256 gốc), lưu ID mới vào new_ids[i].
     *    - COMMIT, bật job->committed = 1 (để cleanup không xóa blob nữa) và trả new_ids[0].
     */
    if (job->index == job->tree->count) {
        Result r = publish_tree(c, created_id); /* Ghi toàn bộ metadata cây mới vào SQLite trong 1 transaction. */
        if (r == RESULT_OK) *done = 1;
        return r;
    }

    /* 2. Thư mục không có nội dung nên bỏ qua; file thì mở ra ở bước đầu tiên. */
    Resource *item = &job->tree->entries[job->index].resource;
    if (item->kind == RESOURCE_DIR) {
        job->index++;
        return RESULT_OK;
    }
    if (job->src_file == NULL) return open_file(job, item); /* Mở blob nguồn và tạo file tạm đích. */

    /* 3. Chép thêm một khúc rồi trả quyền cho vòng select() phục vụ client khác. */
    unsigned char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), job->src_file);
    if (n > 0) {
        if (fwrite(buf, 1, n, job->tmp_file) != n) return IO_ERROR;
        job->copied += n;
        return RESULT_OK;
    }
    return finish_file(job, item); /* Hết file -> kiểm đủ byte rồi đổi tên file tạm sang blob riêng. */
}

/**
 * @brief COPY {id, dest_parent_id}: bắt đầu copy file hoặc thư mục.
 *
 * Trả RESULT_OK ở đây mới chỉ là "đã bắt đầu". Client nhận RESPONSE khi copy xong hẳn, do
 * `run_copy()` trong io_multiplexing.c gửi.
 *
 * @param[in,out] c     Kết nối gửi lệnh.
 * @param[in]     args  Tham số của lệnh.
 * @return RESULT_OK nếu đã bắt đầu; UNAUTHENTICATED, BAD_REQUEST hoặc mã lỗi của `copy_start()`.
 */
Result handle_copy(Client *c, const cJSON *args) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    int64_t id = 0;
    int64_t dest_id = 0;
    if (!json_id(args, "id", &id) || !json_id(args, "dest_parent_id", &dest_id)) { /* Đọc id nguồn và thư mục đích. */
        return BAD_REQUEST;
    }
    c->copy_source_id = id; /* Nhớ lại để ghi audit nếu copy lỗi. */
    return copy_start(c, id, dest_id); /* Kiểm quyền, khóa nguồn, đặt chỗ tên đích và tạo c->copy_job. */
}
