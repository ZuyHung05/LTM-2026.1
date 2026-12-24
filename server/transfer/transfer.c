#include "transfer.h"
#include "../net/stream.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
#include "../protocol/json_args.h"
#include "../resources/locks.h"
#include "../resources/resource.h"
#include "../resources/storage.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Trạng thái của một lần truyền; mỗi kết nối có tối đa một lần truyền. */
struct Transfer {
    int is_upload;
    FILE *file;
    uint64_t size; /* Kích thước cả file. */
    uint64_t done; /* Số byte đã nhận (upload) hoặc đã đọc để gửi (download). */
    Result result; /* Lỗi khi đang nhận; báo cho client lúc FILE_END. */

    /* Chỉ dùng khi upload. */
    int64_t parent_id;
    char name[256];
    char temp_path[64];
    EVP_MD_CTX *hash;

    /* Chỉ dùng khi download. */
    int64_t resource_id;
    char sha256[65];
};

/** @brief Dọn mọi thứ lần truyền đang giữ; không làm gì nếu client không truyền file. */
void transfer_cleanup(Client *c) {
    struct Transfer *t = c->transfer;
    if (t == NULL) return;
    int slot = (int)(c - clients);
    if (t->file != NULL) fclose(t->file);
    if (t->is_upload) {
        EVP_MD_CTX_free(t->hash);
        if (t->temp_path[0] != '\0') storage_remove_temp(t->temp_path);
        reservation_release(t->parent_id, t->name, slot);
    } else {
        lock_release(t->resource_id, slot);
    }
    free(t);
    c->transfer = NULL;
}

/** @brief Bỏ dở lần truyền (mất kết nối, LOGOUT, CANCEL): ghi audit đúng tên thao tác rồi dọn. */
void transfer_abort(Client *c) {
    struct Transfer *t = c->transfer;
    if (t == NULL) return;
    if (t->is_upload) command_audit(c, "UPLOAD", 0, IO_ERROR);
    else command_audit(c, "DOWNLOAD", t->resource_id, IO_ERROR);
    transfer_cleanup(c);
}

/** @brief Đọc kích thước file (số nguyên >= 0) từ JSON; trả 1 nếu hợp lệ. */
static int read_size(const cJSON *item, uint64_t *size) {
    if (!cJSON_IsNumber(item) || item->valuedouble < 0 || item->valuedouble > 9007199254740991.0)
        return 0;
    *size = (uint64_t)item->valuedouble;
    return (double)*size == item->valuedouble;
}

/**
 * @brief Xử lý UPLOAD_BEGIN {parent_id?, name, size}: kiểm quyền, giữ tên, mở file tạm.
 *
 * File chưa xuất hiện trong LIST cho tới khi FILE_END được kiểm tra xong.
 */
Result handle_upload_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;

    /* 1. Đọc tham số. */
    int64_t parent_id = 0;
    uint64_t size = 0;
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(args, "name");
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id) || !cJSON_IsString(name) ||
        !resource_valid_name(name->valuestring) ||
        !read_size(cJSON_GetObjectItemCaseSensitive(args, "size"), &size))
        return BAD_REQUEST;

    /* 2. Kiểm quyền tạo và giữ tên để hai người không upload trùng nhau. */
    Result r = acl_can(c->user_id, parent_id, ACTION_CREATE);
    if (r != RESULT_OK) return r;
    r = resource_reserve_name(parent_id, name->valuestring, (int)(c - clients));
    if (r != RESULT_OK) return r;

    /* 3. Tạo trạng thái; từ đây mọi lỗi chỉ cần gọi transfer_cleanup(). */
    struct Transfer *t = calloc(1, sizeof(*t));
    if (t == NULL) {
        reservation_release(parent_id, name->valuestring, (int)(c - clients));
        return IO_ERROR;
    }
    c->transfer = t;
    t->is_upload = 1;
    t->size = size;
    t->parent_id = parent_id;
    strcpy(t->name, name->valuestring); /* resource_valid_name đã bảo đảm <= 255 byte. */
    t->hash = EVP_MD_CTX_new();
    if (t->hash == NULL || EVP_DigestInit_ex(t->hash, EVP_sha256(), NULL) != 1 ||
        storage_make_temp(t->temp_path, sizeof(t->temp_path), &t->file) != RESULT_OK) {
        transfer_cleanup(c);
        return IO_ERROR;
    }
    *data = cJSON_CreateObject();
    cJSON_AddStringToObject(*data, "state", "READY");
    return RESULT_OK;
}

/** @brief Ghi một khúc FILE_DATA vào file tạm và cộng vào hash. */
static Result save_chunk(struct Transfer *t, const Frame *f) {
    if (t->done + f->len > t->size) return INTEGRITY_ERROR;
    if (fwrite(f->payload, 1, f->len, t->file) != f->len) return IO_ERROR;
    if (EVP_DigestUpdate(t->hash, f->payload, f->len) != 1) return IO_ERROR;
    t->done += f->len;
    return RESULT_OK;
}

/** @brief Tính SHA-256 của dữ liệu đã nhận thành chuỗi hex 64 ký tự. */
static Result finish_hash(struct Transfer *t, char hex[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(t->hash, digest, &len) != 1) return IO_ERROR;
    for (unsigned int i = 0; i < len; ++i) snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    return RESULT_OK;
}

/**
 * @brief Xử lý FILE_END {size, sha256}: kiểm tra đủ byte, đúng hash rồi mới lưu chính thức.
 * @return RESULT_OK và ID file mới, hoặc BAD_REQUEST, INTEGRITY_ERROR, IO_ERROR.
 */
static Result finish_upload(Client *c, const Frame *f, int64_t *id) {
    struct Transfer *t = c->transfer;
    if (t->result != RESULT_OK) return t->result;

    /* 1. So kích thước và hash client gửi với dữ liệu server thật sự nhận được. */
    cJSON *end = cJSON_ParseWithLength((const char *)f->payload, f->len);
    uint64_t size = 0;
    char hex[65] = "";
    const cJSON *sha256 = cJSON_GetObjectItemCaseSensitive(end, "sha256");
    Result r = BAD_REQUEST;
    if (read_size(cJSON_GetObjectItemCaseSensitive(end, "size"), &size) && cJSON_IsString(sha256))
        r = finish_hash(t, hex);
    if (r == RESULT_OK &&
        (size != t->size || t->done != t->size || strcmp(hex, sha256->valuestring) != 0))
        r = INTEGRITY_ERROR;
    cJSON_Delete(end);
    if (r != RESULT_OK) return r;

    /* 2. Đóng file tạm, chuyển sang storage/blobs. */
    char key[65];
    int closed = fclose(t->file);
    t->file = NULL;
    if (closed != 0 || storage_new_key(key) != RESULT_OK ||
        storage_commit_temp(t->temp_path, key) != RESULT_OK)
        return IO_ERROR;
    t->temp_path[0] = '\0';

    /* 3. Ghi metadata; nếu lỗi thì bỏ blob vừa chuyển. */
    UploadCommit commit = {.owner_id = c->user_id, .parent_id = t->parent_id, .name = t->name,
                           .storage_key = key, .sha256 = hex, .size = t->size,
                           .client_id = (int)(c - clients)};
    r = resource_commit_upload(&commit, id);
    if (r != RESULT_OK) storage_remove_blob(key);
    return r;
}

/**
 * @brief Nhận FILE_DATA hoặc FILE_END của upload.
 *
 * Client gửi liên tục, không chờ trả lời từng khúc. Nếu lỗi giữa chừng, server bỏ qua các khúc
 * còn lại và chỉ trả một RESPONSE khi gặp FILE_END, nên hai bên không bị lệch thứ tự.
 */
int transfer_on_frame(Client *c, const Frame *f) {
    struct Transfer *t = c->transfer;
    if (t == NULL || !t->is_upload) return command_respond(c, INVALID_STATE, NULL);
    if (f->type == FILE_DATA) {
        if (t->result == RESULT_OK) t->result = save_chunk(t, f);
        return 0;
    }

    int64_t id = 0;
    Result r = finish_upload(c, f, &id);
    transfer_cleanup(c);
    return command_transfer_finished(c, "UPLOAD", r, id);
}

/** @brief Xử lý DOWNLOAD_BEGIN {id}: kiểm quyền, giữ khóa đọc, mở blob. */
Result handle_download_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;
    int64_t id = 0;
    if (!json_id(cJSON_GetObjectItemCaseSensitive(args, "id"), &id)) return BAD_REQUEST;
    Resource item;
    Result r = resource_get(id, &item);
    if (r != RESULT_OK) return r;
    if (item.kind != RESOURCE_FILE) return BAD_REQUEST;
    r = acl_can(c->user_id, id, ACTION_READ);
    if (r != RESULT_OK) return r;

    /* Khóa đọc: trong lúc tải, lệnh xóa/đổi tên/di chuyển file này nhận BUSY. */
    r = lock_acquire(id, LOCK_READ, (int)(c - clients));
    if (r != RESULT_OK) return r;
    struct Transfer *t = calloc(1, sizeof(*t));
    if (t == NULL) {
        lock_release(id, (int)(c - clients));
        return IO_ERROR;
    }
    c->transfer = t;
    t->resource_id = id;
    t->size = item.size;
    strcpy(t->sha256, item.sha256);
    r = storage_open_blob(item.storage_key, &t->file);
    if (r != RESULT_OK) {
        transfer_cleanup(c);
        return IO_ERROR;
    }

    *data = cJSON_CreateObject();
    cJSON_AddStringToObject(*data, "state", "READY");
    cJSON_AddStringToObject(*data, "name", item.name);
    cJSON_AddNumberToObject(*data, "size", (double)item.size);
    cJSON_AddStringToObject(*data, "sha256", item.sha256);
    return RESULT_OK;
}

int transfer_wants_writable(const Client *c) {
    return c->transfer != NULL && !c->transfer->is_upload;
}

/** @brief Gửi FILE_END {size, sha256} rồi nhả khóa đọc. */
static int finish_download(Client *c) {
    struct Transfer *t = c->transfer;
    char json[160];
    int len = snprintf(json, sizeof(json), "{\"size\":%llu,\"sha256\":\"%s\"}",
                       (unsigned long long)t->size, t->sha256);
    if (frame_enqueue(c, FILE_END, json, (uint32_t)len) < 0) return -1;
    int64_t id = t->resource_id;
    transfer_cleanup(c);
    command_audit(c, "DOWNLOAD", id, RESULT_OK);
    return 0;
}

/**
 * @brief Mỗi lượt select() chỉ đọc và gửi một khúc, nên client khác vẫn được phục vụ.
 */
int transfer_on_writable(Client *c) {
    struct Transfer *t = c->transfer;
    if (t->done == t->size) return finish_download(c);

    uint8_t chunk[DATA_MAX];
    uint64_t left = t->size - t->done;
    size_t want = (left < DATA_MAX) ? (size_t)left : DATA_MAX;
    if (fread(chunk, 1, want, t->file) != want) {
        int64_t id = t->resource_id;
        transfer_cleanup(c);
        return command_transfer_finished(c, "DOWNLOAD", IO_ERROR, id);
    }
    t->done += want;
    return frame_enqueue(c, FILE_DATA, chunk, (uint32_t)want);
}

/** @brief Xử lý CANCEL {}: bỏ lần truyền đang chạy, kết nối vẫn dùng tiếp được. */
Result handle_cancel(Client *c, const cJSON *args, cJSON **data) {
    (void)args;
    (void)data;
    if (!c->authenticated) return UNAUTHENTICATED;
    if (c->transfer == NULL) return INVALID_STATE;
    transfer_abort(c);
    return RESULT_OK;
}
