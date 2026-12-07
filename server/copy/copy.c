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

/*
 * Struct lưu trạng thái của 1 tiến trình COPY file đang chạy rải qua nhiều vòng select().
 * Thay vì copy nguyên file lớn trong 1 lần gọi (làm treo toàn bộ server), mỗi vòng select()
 * sẽ gọi copy_step() copy tối đa 64 KiB rồi nhường CPU cho các client khác.
 */
struct CopyJob {
    FILE *source_file;          /* File blob nguồn đang mở đọc ("rb"). */
    FILE *temporary_file;       /* File tạm trong storage/tmp/ đang ghi bản sao. */
    EVP_MD_CTX *digest;         /* Ngữ cảnh OpenSSL tính SHA-256 dần theo từng khúc 64 KiB. */
    Resource source;            /* Thông tin metadata của file nguồn (id, name, size, sha256...). */
    int64_t destination_id;     /* ID thư mục đích nơi lưu bản copy. */
    int client_id;              /* Chỉ số slot client (0..29) đang thực hiện COPY. */
    uint64_t copied;            /* Số byte đã copy được tính tới thời điểm hiện tại. */
    char temporary_path[64];    /* Đường dẫn file tạm (để xóa nếu lỗi hoặc chưa commit). */
    char storage_key[65];       /* Storage key mới (64 hex) của bản copy sau khi tạo xong. */
    int blob_committed;         /* = 1 nếu đã dời file tạm sang storage/blobs/<key>.bin. */
    int metadata_committed;     /* = 1 nếu đã INSERT xong dòng mới vào bảng `resources`. */
    int lock_acquired;          /* = 1 nếu đã lấy LOCK_READ trên file nguồn. */
    int reservation_acquired;   /* = 1 nếu đã đặt chỗ tên tại thư mục đích. */
};

/* Helper: đổi mảng 32 byte SHA-256 sang chuỗi 64 ký tự hex thường ('0'..'9','a'..'f'). */
static void sha256_to_hex(const unsigned char raw[32], char hex[65]) {
    const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex[2 * i] = digits[raw[i] >> 4];
        hex[2 * i + 1] = digits[raw[i] & 0x0F];
    }
    hex[64] = '\0';
}

/**
 * @brief Giải phóng toàn bộ tài nguyên của tiến trình COPY: đóng FILE*, hủy EVP, nhả lock/reservation,
 *        và xóa file tạm / blob mồ côi nếu chưa lưu xong metadata (KHÔNG bao giờ đụng vào file nguồn).
 *
 * [Caller]:
 * - copy_start() bên dưới gọi nếu gặp lỗi giữa chừng lúc chuẩn bị job.
 * - run_server_loop() trong io_multiplexing.c gọi ngay khi copy_step() báo done hoặc lỗi.
 * - client_remove() trong net/client.c gọi nếu client ngắt kết nối đột ngột lúc đang copy dở.
 *
 * @param[in,out] client Client sở hữu copy_job; sau hàm này client->copy_job == NULL.
 */
void copy_cleanup(Client *client) {
    if (client == NULL || client->copy_job == NULL) {
        return;
    }
    struct CopyJob *job = client->copy_job;

    /* 1. Đóng các file đang mở và giải phóng ngữ cảnh băm SHA-256. */
    if (job->source_file != NULL) {
        fclose(job->source_file);
    }
    if (job->temporary_file != NULL) {
        fclose(job->temporary_file);
    }
    if (job->digest != NULL) {
        EVP_MD_CTX_free(job->digest);
    }

    /* 2. Nếu copy thất bại giữa chừng: xóa file tạm (hoặc xóa blob mới nếu DB chưa lưu được). */
    if (job->temporary_path[0] != '\0') {
        storage_remove_temp(job->temporary_path);
    }
    if (job->blob_committed && !job->metadata_committed) {
        storage_remove_blob(job->storage_key);
    }

    /* 3. Nhả khóa đọc trên file nguồn và nhả đặt chỗ tên ở thư mục đích. */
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
 * @brief Kiểm tra điều kiện, kiểm tra quyền ACL và khởi tạo CopyJob trên socket `client`.
 *        Lưu ý: hàm này CHỈ chuẩn bị (mở file, lấy lock, đặt chỗ tên) chứ chưa copy dữ liệu ngay;
 *        việc copy từng khúc 64 KiB sẽ do run_server_loop() gọi copy_step() ở các vòng select() sau.
 *
 * [Caller]: dispatch_resource() trong command.c gọi khi nhận lệnh COPY(id, dest_parent_id).
 *           Nếu trả RESULT_OK, command_dispatch() thoát sớm chưa gửi RESPONSE (đợi copy xong mới gửi).
 *
 * @param[in,out] client         Client đã đăng nhập (sẽ giữ con trỏ client->copy_job).
 * @param[in]     source_id      ID file nguồn cần sao chép.
 * @param[in]     destination_id ID thư mục đích.
 * @return RESULT_OK nếu khởi tạo thành công, hoặc mã lỗi (INVALID_STATE, BAD_REQUEST, FORBIDDEN, BUSY, CONFLICT...).
 */
Result copy_start(Client *client, int64_t source_id, int64_t destination_id) {
    /* Mỗi socket chỉ chạy tối đa 1 tác vụ copy/transfer tại một thời điểm. */
    if (client == NULL || client->copy_job != NULL || client->transfer != NULL) {
        return INVALID_STATE;
    }

    /* Bước 1: Đọc metadata nguồn và đích; Ngày 4 chỉ copy FILE vào một thư mục DIR. */
    Resource source, destination;
    Result r = resource_get(source_id, &source);
    if (r != RESULT_OK) {
        return r;
    }
    r = resource_get(destination_id, &destination);
    if (r != RESULT_OK) {
        return r;
    }
    if (source.kind != RESOURCE_FILE || destination.kind != RESOURCE_DIR) {
        return BAD_REQUEST;
    }
    if (source.storage_key[0] == '\0' || strlen(source.sha256) != 64) {
        return INTEGRITY_ERROR;
    }

    /* Bước 2: Kiểm tra quyền 2 đầu: cần quyền đọc (ACTION_COPY) ở nguồn và quyền tạo (ACTION_CREATE) ở đích. */
    r = acl_can(client->user_id, source_id, ACTION_COPY);
    if (r != RESULT_OK) {
        return r;
    }
    r = acl_can(client->user_id, destination_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }

    /* Bước 3: Cấp phát struct CopyJob và gắn vào `client->copy_job`. */
    struct CopyJob *job = calloc(1, sizeof(struct CopyJob));
    if (job == NULL) {
        return IO_ERROR;
    }
    job->source = source;
    job->destination_id = destination_id;
    job->client_id = (int)(client - clients);
    client->copy_job = job;

    /* Bước 4: Lấy LOCK_READ trên file nguồn (chặn ai đó DELETE/MOVE file đang copy)
     * và đặt chỗ tên ở thư mục đích (chặn ai đó tạo/upload trùng tên lúc đang copy). */
    r = lock_acquire(source_id, LOCK_READ, job->client_id);
    if (r != RESULT_OK) {
        copy_cleanup(client);
        return r;
    }
    job->lock_acquired = 1;

    r = resource_reserve_name(destination_id, source.name, job->client_id);
    if (r != RESULT_OK) {
        copy_cleanup(client);
        return r;
    }
    job->reservation_acquired = 1;

    /* Bước 5: Mở blob nguồn để đọc, tạo file tạm trong storage/tmp/ để ghi, và khởi tạo SHA-256. */
    r = storage_open_blob(source.storage_key, &job->source_file);
    if (r != RESULT_OK) {
        copy_cleanup(client);
        return r;
    }
    r = storage_make_temp(job->temporary_path, sizeof(job->temporary_path), &job->temporary_file);
    if (r != RESULT_OK) {
        copy_cleanup(client);
        return r;
    }

    job->digest = EVP_MD_CTX_new();
    if (job->digest == NULL || EVP_DigestInit_ex(job->digest, EVP_sha256(), NULL) != 1) {
        copy_cleanup(client);
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief Thực hiện 1 bước copy tối đa 64 KiB; khi đọc tới cuối file (EOF) thì kiểm tra SHA-256,
 *        chuyển file tạm sang storage/blobs/ với key mới và lưu metadata vào SQLite.
 *
 * [Caller]: Hàm run_server_loop() trong server/io/io_multiplexing.c gọi mỗi vòng lặp select()
 *           cho các client đang có `c->copy_job != NULL`:
 *           - Nếu trả RESULT_OK và `*done == 0`: đặt `pending = 1` để vòng sau copy tiếp 64 KiB.
 *           - Nếu `*done == 1` hoặc trả lỗi: gọi copy_cleanup(c) rồi gọi command_copy_finished()
 *             để ghi audit và gửi RESPONSE cuối cho client.
 *
 * @param[in,out] client     Client đang có copy_job.
 * @param[out]    done       Ghi 1 khi đã copy và lưu DB xong hoàn toàn, 0 khi còn cần gọi tiếp.
 * @param[out]    created_id Ghi ID của bản copy mới tạo trong bảng `resources` (khi `*done == 1`).
 * @return RESULT_OK khi đang chạy hoặc hoàn tất, hoặc mã lỗi (IO_ERROR, INTEGRITY_ERROR, CONFLICT...).
 */
Result copy_step(Client *client, int *done, int64_t *created_id) {
    if (client == NULL || client->copy_job == NULL || done == NULL || created_id == NULL) {
        return INVALID_STATE;
    }
    struct CopyJob *job = client->copy_job;
    *done = 0;
    *created_id = 0;

    /* ==================== PHA 1: Copy tối đa 1 khúc 64 KiB trong lượt này ==================== */
    unsigned char buffer[65536];
    size_t count = fread(buffer, 1, sizeof(buffer), job->source_file);
    if (count > 0) {
        /* Ghi đúng `count` byte sang file tạm và cập nhật SHA-256 ngay trên dữ liệu vừa đọc. */
        if (fwrite(buffer, 1, count, job->temporary_file) != count ||
            EVP_DigestUpdate(job->digest, buffer, count) != 1) {
            return IO_ERROR;
        }
        job->copied += count;
        /* Trả RESULT_OK với *done = 0 để nhường vòng lặp select() phục vụ các client khác. */
        return RESULT_OK;
    }

    if (ferror(job->source_file)) {
        return IO_ERROR;
    }

    /* ==================== PHA 2: Đã đọc hết file (EOF) -> Kiểm hash & Commit ==================== */
    /* Bước 1: Kiểm tra tổng số byte đã copy khớp đúng với cột `size` của file nguồn. */
    if (!feof(job->source_file) || job->copied != job->source.size) {
        return INTEGRITY_ERROR;
    }

    /* Bước 2: Chốt mã băm SHA-256 của dữ liệu vừa copy và so sánh với `source.sha256`. */
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(job->digest, hash, &hash_len) != 1 || hash_len != 32) {
        return IO_ERROR;
    }
    char hex[65];
    sha256_to_hex(hash, hex);
    if (strcmp(hex, job->source.sha256) != 0) {
        return INTEGRITY_ERROR;
    }

    /* Bước 3: Đóng cả 2 file (đẩy hết buffer stdio xuống đĩa trước khi đổi tên sang storage/blobs/). */
    int close_src = fclose(job->source_file);
    job->source_file = NULL;
    int close_tmp = fclose(job->temporary_file);
    job->temporary_file = NULL;
    if (close_src != 0 || close_tmp != 0) {
        return IO_ERROR;
    }

    /* Bước 4: Sinh `storage_key` MỚI (tạo blob độc lập với file nguồn) và di chuyển file tạm sang blobs/. */
    Result r = storage_new_key(job->storage_key);
    if (r != RESULT_OK) {
        return r;
    }
    r = storage_commit_temp(job->temporary_path, job->storage_key);
    if (r != RESULT_OK) {
        return r;
    }
    job->temporary_path[0] = '\0';
    job->blob_committed = 1;

    /* Bước 5: Lưu dòng metadata bản copy (owner là người copy, visibility mặc định PRIVATE) vào SQLite. */
    UploadCommit commit = {
        .owner_id = client->user_id,
        .parent_id = job->destination_id,
        .name = job->source.name,
        .storage_key = job->storage_key,
        .sha256 = hex,
        .size = job->copied,
        .client_id = job->client_id,
    };
    r = resource_commit_upload(&commit, created_id);
    if (r != RESULT_OK) {
        return r;
    }

    job->metadata_committed = 1;
    *done = 1;
    return RESULT_OK;
}
