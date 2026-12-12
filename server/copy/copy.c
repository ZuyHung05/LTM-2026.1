#include "copy.h"
#include "../permissions/acl.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/storage.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Trạng thái 1 job COPY file chạy từng khúc 64 KiB trong event loop để không treo server. */
struct CopyJob {
    FILE *src_file;
    FILE *tmp_file;
    EVP_MD_CTX *sha;
    Resource source;
    int64_t dest_id;
    int client_id;
    uint64_t copied;
    char tmp_path[64];
    char new_key[65];
};

static void bytes_to_hex(const unsigned char raw[32], char hex[65]) {
    const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex[2 * i] = digits[raw[i] >> 4];
        hex[2 * i + 1] = digits[raw[i] & 0x0F];
    }
    hex[64] = '\0';
}

/* Dọn dẹp toàn bộ tài nguyên của CopyJob (file, SHA-256, file tạm, khóa đọc, đặt chỗ tên). */
void copy_cleanup(Client *c) {
    if (c == NULL || c->copy_job == NULL) {
        return;
    }
    struct CopyJob *job = c->copy_job;

    if (job->src_file) fclose(job->src_file);
    if (job->tmp_file) fclose(job->tmp_file);
    if (job->sha) EVP_MD_CTX_free(job->sha);
    if (job->tmp_path[0]) storage_remove_temp(job->tmp_path);

    lock_release(job->source.id, job->client_id);
    reservation_release(job->dest_id, job->source.name, job->client_id);

    free(job);
    c->copy_job = NULL;
}

/* Kiểm quyền, lấy khóa đọc nguồn + đặt chỗ tên đích, mở file và tạo CopyJob trên socket `c`. */
Result copy_start(Client *c, int64_t source_id, int64_t destination_id) {
    if (c->copy_job != NULL || c->transfer != NULL) {
        return INVALID_STATE;
    }

    Resource src, dst;
    Result r = resource_get(source_id, &src);
    if (r != RESULT_OK) return r;
    r = resource_get(destination_id, &dst);
    if (r != RESULT_OK) return r;
    if (src.kind != RESOURCE_FILE || dst.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }

    /* Cần quyền đọc (ACTION_COPY) ở nguồn và quyền tạo (ACTION_CREATE) ở đích. */
    if ((r = acl_can(c->user_id, source_id, ACTION_COPY)) != RESULT_OK) return r;
    if ((r = acl_can(c->user_id, destination_id, ACTION_CREATE)) != RESULT_OK) return r;

    int client_id = (int)(c - clients);
    if ((r = lock_acquire(source_id, LOCK_READ, client_id)) != RESULT_OK) return r;
    if ((r = resource_reserve_name(destination_id, src.name, client_id)) != RESULT_OK) {
        lock_release(source_id, client_id);
        return r;
    }

    struct CopyJob *job = calloc(1, sizeof(struct CopyJob));
    if (job == NULL) {
        lock_release(source_id, client_id);
        reservation_release(destination_id, src.name, client_id);
        return IO_ERROR;
    }
    job->source = src;
    job->dest_id = destination_id;
    job->client_id = client_id;
    c->copy_job = job;

    if ((r = storage_open_blob(src.storage_key, &job->src_file)) != RESULT_OK ||
        (r = storage_make_temp(job->tmp_path, sizeof(job->tmp_path), &job->tmp_file)) !=
            RESULT_OK) {
        copy_cleanup(c);
        return r;
    }

    job->sha = EVP_MD_CTX_new();
    if (job->sha == NULL || EVP_DigestInit_ex(job->sha, EVP_sha256(), NULL) != 1) {
        copy_cleanup(c);
        return IO_ERROR;
    }
    return RESULT_OK;
}

/* Copy tối đa 64 KiB mỗi lượt select(); khi hết file thì kiểm SHA-256 rồi commit blob + DB. */
Result copy_step(Client *c, int *done, int64_t *created_id) {
    struct CopyJob *job = c->copy_job;
    *done = 0;
    *created_id = 0;

    /* 1. Đọc và ghi 1 khúc tối đa 64 KiB, đồng thời cập nhật SHA-256. */
    unsigned char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), job->src_file);
    if (n > 0) {
        if (fwrite(buf, 1, n, job->tmp_file) != n || EVP_DigestUpdate(job->sha, buf, n) != 1) {
            return IO_ERROR;
        }
        job->copied += n;
        return RESULT_OK; /* Chưa xong -> nhường CPU cho vòng select() tiếp theo. */
    }

    /* 2. Hết file (EOF) -> đối chiếu size và SHA-256 với file nguồn. */
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (job->copied != job->source.size ||
        EVP_DigestFinal_ex(job->sha, digest, &digest_len) != 1) {
        return INTEGRITY_ERROR;
    }
    char hex[65];
    bytes_to_hex(digest, hex);
    if (strcmp(hex, job->source.sha256) != 0) {
        return INTEGRITY_ERROR;
    }

    fclose(job->src_file);
    job->src_file = NULL;
    fclose(job->tmp_file);
    job->tmp_file = NULL;

    /* 3. Sinh key mới (blob độc lập với bản gốc), chuyển vào storage/blobs/ và lưu SQLite. */
    Result r = storage_new_key(job->new_key);
    if (r != RESULT_OK) return r;
    r = storage_commit_temp(job->tmp_path, job->new_key);
    if (r != RESULT_OK) return r;
    job->tmp_path[0] = '\0'; /* File tạm đã chuyển thành blob nên copy_cleanup không xóa nữa. */

    UploadCommit commit = {c->user_id, job->dest_id, job->source.name, job->new_key,
                           hex,        job->copied,  job->client_id};
    r = resource_commit_upload(&commit, created_id);
    if (r != RESULT_OK) {
        storage_remove_blob(job->new_key);
        return r;
    }

    *done = 1;
    return RESULT_OK;
}
