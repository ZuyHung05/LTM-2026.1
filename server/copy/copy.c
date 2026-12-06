#include "copy.h"
#include "../permissions/acl.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/storage.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct CopyJob {
    FILE *source_file, *temporary_file;
    EVP_MD_CTX *digest;
    Resource source;
    int64_t destination_id;
    int client_id;
    uint64_t copied;
    char temporary_path[64], storage_key[65];
    int blob_committed, metadata_committed;
    int lock_acquired, reservation_acquired;
};

/**
 * @brief Giải phóng FILE, EVP, read lock và reservation của COPY.
 * Nếu chưa có metadata, dọn cả temp và blob mới; không đụng file nguồn.
 * @param[in,out] client Socket sở hữu job, copy_job được đặt NULL.
 */
void copy_cleanup(Client *client) {
    if (!client || !client->copy_job) {
        return;
    }
    struct CopyJob *job = client->copy_job;
    if (job->source_file) {
        fclose(job->source_file);
    }
    if (job->temporary_file) {
        fclose(job->temporary_file);
    }
    if (job->digest) {
        EVP_MD_CTX_free(job->digest);
    }
    if (job->temporary_path[0]) {
        storage_remove_temp(job->temporary_path);
    }
    if (job->blob_committed && !job->metadata_committed) {
        storage_remove_blob(job->storage_key);
    }
    if (job->lock_acquired) {
        lock_release(job->source.id, job->client_id);
    }
    if (job->reservation_acquired) {
        reservation_release(job->destination_id, job->source.name, job->client_id);
    }
    free(job);
    client->copy_job = NULL;
}

/**
 * @brief Kiểm ACL và chuẩn bị job COPY file trên một socket.
 * @param[in,out] client Socket đã LOGIN; nhận ownership job khi thành công.
 * @param[in] source_id ID FILE nguồn.
 * @param[in] destination_id ID DIR đích.
 * @return RESULT_OK hoặc lỗi ACL/resource/lock/storage. Lỗi tự cleanup.
 */
Result copy_start(Client *client, int64_t source_id, int64_t destination_id) {
    if (!client || client->copy_job || client->transfer) {
        return INVALID_STATE;
    }
    Resource source, destination;
    Result result = resource_get(source_id, &source);
    if (result != RESULT_OK) {
        return result;
    }
    result = resource_get(destination_id, &destination);
    if (result != RESULT_OK) {
        return result;
    }
    if (source.kind != RESOURCE_FILE || destination.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    if (source.storage_key[0] == '\0' || strlen(source.sha256) != 64) {
        return INTEGRITY_ERROR;
    }
    result = acl_can(client->user_id, source_id, ACTION_COPY);
    if (result != RESULT_OK) {
        return result;
    }
    result = acl_can(client->user_id, destination_id, ACTION_CREATE);
    if (result != RESULT_OK) {
        return result;
    }
    struct CopyJob *job = calloc(1, sizeof(*job));
    if (!job) {
        return IO_ERROR;
    }
    job->source = source;
    job->destination_id = destination_id;
    job->client_id = (int)(client - clients);
    client->copy_job = job;
    /* Giữ nguồn để DELETE/MOVE không đổi file đang đọc; giữ tên đích để
     * transfer khác không tạo cùng tên trước khi metadata COPY được commit. */
    result = lock_acquire(source_id, LOCK_READ, job->client_id);
    if (result != RESULT_OK) {
        goto fail;
    }
    job->lock_acquired = 1;
    result = resource_reserve_name(destination_id, source.name, job->client_id);
    if (result != RESULT_OK) {
        goto fail;
    }
    job->reservation_acquired = 1;
    /* fopen và mkstemp được gói trong storage; job sở hữu cả hai FILE* cho
     * đến khi hoàn tất hoặc copy_cleanup xử lý lỗi. */
    result = storage_open_blob(source.storage_key, &job->source_file);
    if (result != RESULT_OK) {
        goto fail;
    }
    result =
        storage_make_temp(job->temporary_path, sizeof(job->temporary_path), &job->temporary_file);
    if (result != RESULT_OK) {
        goto fail;
    }
    job->digest = EVP_MD_CTX_new();
    if (!job->digest || EVP_DigestInit_ex(job->digest, EVP_sha256(), NULL) != 1) {
        result = IO_ERROR;
        goto fail;
    }
    return RESULT_OK;
fail:
    copy_cleanup(client);
    return result;
}

/**
 * @brief Copy tối đa 64 KiB một lượt, hoặc commit khi đã đọc hết nguồn.
 * @param[in,out] client Socket có job đang chạy.
 * @param[out] done 1 khi đã có kết quả cuối, 0 khi cần lượt khác.
 * @param[out] created_id ID bản copy khi hoàn tất thành công.
 * @return RESULT_OK khi đang chạy/đã hoàn tất, hoặc mã lỗi cuối.
 * Caller gửi response rồi gọi copy_cleanup nếu done hoặc lỗi.
 */
Result copy_step(Client *client, int *done, int64_t *created_id) {
    if (!client || !client->copy_job || !done || !created_id) {
        return INVALID_STATE;
    }
    struct CopyJob *job = client->copy_job;
    *done = 0;
    *created_id = 0;
    unsigned char buffer[65536];
    /* fread chỉ lấy tối đa một chunk mỗi lượt event loop để socket khác còn
     * cơ hội được select/dispatch; số byte trả về có thể nhỏ hơn buffer. */
    size_t count = fread(buffer, 1, sizeof(buffer), job->source_file);
    if (count > 0) {
        if (job->copied > job->source.size || count > job->source.size - job->copied) {
            return INTEGRITY_ERROR;
        }
        /* fwrite ghi đúng phần vừa đọc; EVP cập nhật hash ngay trên cùng bytes,
         * không cần đọc lại blob mới vào RAM. */
        if (fwrite(buffer, 1, count, job->temporary_file) != count ||
            EVP_DigestUpdate(job->digest, buffer, count) != 1) {
            return IO_ERROR;
        }
        job->copied += count;
        return RESULT_OK;
    }
    if (ferror(job->source_file)) {
        return IO_ERROR;
    }
    if (!feof(job->source_file) || job->copied != job->source.size) {
        return INTEGRITY_ERROR;
    }
    /* Chỉ sau EOF mới đối chiếu size và SHA-256 với metadata nguồn. */
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length = 0;
    if (EVP_DigestFinal_ex(job->digest, hash, &hash_length) != 1 || hash_length != 32) {
        return IO_ERROR;
    }
    char hex[65];
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        hex[2 * i] = digits[hash[i] >> 4];
        hex[2 * i + 1] = digits[hash[i] & 15];
    }
    hex[64] = '\0';
    if (strcmp(hex, job->source.sha256) != 0) {
        return INTEGRITY_ERROR;
    }
    if (fclose(job->source_file) != 0) {
        job->source_file = NULL;
        return IO_ERROR;
    }
    job->source_file = NULL;
    if (fclose(job->temporary_file) != 0) {
        job->temporary_file = NULL;
        return IO_ERROR;
    }
    job->temporary_file = NULL;
    /* Blob được commit trước metadata; nếu INSERT SQLite lỗi, copy_cleanup
     * xóa blob mới. Không bao giờ dùng lại storage_key của nguồn. */
    Result result = storage_new_key(job->storage_key);
    if (result != RESULT_OK) {
        return result;
    }
    result = storage_commit_temp(job->temporary_path, job->storage_key);
    if (result != RESULT_OK) {
        return result;
    }
    job->temporary_path[0] = '\0';
    job->blob_committed = 1;
    UploadCommit input = {
        client->user_id, job->destination_id, job->source.name, job->storage_key, hex,
        job->copied,     job->client_id};
    result = resource_commit_upload(&input, created_id);
    if (result != RESULT_OK) {
        return result;
    }
    job->metadata_committed = 1;
    *done = 1;
    return RESULT_OK;
}
