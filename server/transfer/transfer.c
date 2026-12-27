/*
 * Upload và download một file. Mỗi lượt select() chỉ xử lý một khúc 64 KiB, nên file 30 GB cũng
 * không nằm trong RAM và không chặn client khác.
 *
 *   Upload:   UPLOAD_BEGIN -> READY -> FILE_DATA... -> FILE_END -> kiểm SHA-256 -> lưu DB -> {id}
 *   Download: DOWNLOAD_BEGIN -> READY -> FILE_DATA... -> FILE_END (client tự kiểm SHA-256)
 */
#include "transfer.h"
#include "../database/db.h"
#include "../permissions/acl.h"
#include "../protocol/command.h"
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

/**
 * @brief Dọn sạch toàn bộ tài nguyên lần truyền đang giữ (FILE, SHA, temp, đặt chỗ hoặc khóa đọc).
 *
 * An toàn khi gọi nếu `c->transfer == NULL`; giải phóng bộ nhớ và đặt `c->transfer = NULL`.
 *
 * @param[in,out] c  Kết nối client cần dọn trạng thái truyền file.
 */
void transfer_cleanup(Client *c) {
    struct Transfer *t = c->transfer;
    if (t == NULL) return;
    int slot = (int)(c - clients);
    if (t->file != NULL) fclose(t->file);
    if (t->is_upload) {
        EVP_MD_CTX_free(t->hash);
        if (t->temp_path[0] != '\0') storage_remove_temp(t->temp_path); /* Xóa tệp tạm nếu upload chưa commit. */
        reservation_release(t->parent_id, t->name, slot);               /* Nhả giữ chỗ tên trong RAM. */
    } else {
        lock_release(t->resource_id, slot); /* Nhả khóa đọc LOCK_READ sau khi download xong/hủy. */
    }
    free(t);
    c->transfer = NULL;
}

/**
 * @brief Bỏ dở lần truyền (mất kết nối, LOGOUT, CANCEL): ghi audit đúng tên thao tác rồi dọn.
 *
 * @param[in,out] c  Kết nối client có lượt truyền đang bị hủy giữa chừng.
 */
void transfer_abort(Client *c) {
    struct Transfer *t = c->transfer;
    if (t == NULL) return;
    if (t->is_upload) {
        audit_log(c->user_id, "UPLOAD", 0, IO_ERROR, NULL); /* Ghi audit UPLOAD bị hủy/đứt mạng. */
    } else {
        audit_log(c->user_id, "DOWNLOAD", t->resource_id, IO_ERROR, NULL); /* Ghi audit DOWNLOAD bị hủy/đứt mạng. */
    }
    transfer_cleanup(c); /* Đóng file, xóa tạm/nhả khóa và free c->transfer. */
}

/**
 * @brief Đọc trường `size` (số nguyên trong khoảng `0..2^53 - 1`) của object JSON.
 *
 * @param[in]  args  Object JSON có trường `size`.
 * @param[out] size  Nhận giá trị kích thước `uint64_t` khi hợp lệ (thuộc caller).
 * @return 1 nếu hợp lệ và đã ghi `*size`; 0 nếu thiếu, sai kiểu, âm hoặc có phần thập phân.
 */
static int read_size(const cJSON *args, uint64_t *size) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(args, "size");
    /* JSON lưu số dạng double, chỉ chính xác tới 2^53 - 1 (khoảng 9 triệu GB). */
    if (!cJSON_IsNumber(item) || item->valuedouble < 0 || item->valuedouble > 9007199254740991.0)
        return 0;
    *size = (uint64_t)item->valuedouble;
    return (double)*size == item->valuedouble;
}

/**
 * @brief Xử lý UPLOAD_BEGIN `{parent_id?, name, size}`: kiểm quyền, giữ tên, mở file tạm.
 *
 * File chưa xuất hiện trong LIST cho tới khi `FILE_END` được kiểm tra và commit thành công.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (gán `c->transfer` khi thành công).
 * @param[in]     args  JSON chứa `parent_id?`, `name`, `size`.
 * @param[out]    data  Nhận `{state:"READY"}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, FORBIDDEN, NOT_FOUND, CONFLICT, BUSY hoặc IO_ERROR.
 */
Result handle_upload_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;

    /* 1. Đọc tham số. */
    int64_t parent_id = 0;
    uint64_t size = 0;
    const char *name = json_text(args, "name"); /* Đọc tên file cần tải lên từ JSON args. */
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id) || /* Đọc thư mục đích (mặc định c->cwd_id). */
        !resource_valid_name(name) ||                             /* Kiểm tên file hợp lệ (1..255B, không '/'). */
        !read_size(args, &size)) {                                /* Đọc kích thước nguyên không âm (<= 2^53-1). */
        return BAD_REQUEST;
    }

    /* 2. Kiểm quyền tạo và giữ tên để hai người không upload trùng nhau. */
    int slot = (int)(c - clients);
    Result r = acl_can(c->user_id, parent_id, ACTION_CREATE); /* Kiểm quyền ghi (w+x) trên thư mục đích. */
    if (r != RESULT_OK) return r;
    r = resource_reserve_name(parent_id, name, slot); /* Kiểm trùng tên trong DB và giữ chỗ tên trong RAM. */
    if (r != RESULT_OK) return r;

    /* 3. Tạo trạng thái; từ đây mọi lỗi chỉ cần gọi transfer_cleanup(). */
    struct Transfer *t = calloc(1, sizeof(*t));
    if (t == NULL) {
        reservation_release(parent_id, name, slot); /* Nhả đặt chỗ tên khi thiếu RAM. */
        return IO_ERROR;
    }
    c->transfer = t;
    t->is_upload = 1;
    t->size = size;
    t->parent_id = parent_id;
    strcpy(t->name, name); /* resource_valid_name đã bảo đảm <= 255 byte. */

    /* 4. Chuẩn bị tính SHA-256 dần theo từng khúc, và mở file tạm để ghi. */
    t->hash = EVP_MD_CTX_new();
    if (t->hash == NULL || EVP_DigestInit_ex(t->hash, EVP_sha256(), NULL) != 1 ||
        storage_make_temp(t->temp_path, sizeof(t->temp_path), &t->file) != RESULT_OK) { /* Tạo file tạm trong storage/tmp/. */
        transfer_cleanup(c); /* Dọn sạch tài nguyên đã tạo khi khởi tạo thất bại. */
        return IO_ERROR;
    }

    /* 5. READY: client được phép gửi FILE_DATA. */
    *data = cJSON_CreateObject();
    cJSON_AddStringToObject(*data, "state", "READY");
    return RESULT_OK;
}

/**
 * @brief Ghi một khúc `FILE_DATA` vào tệp tạm và cập nhật ngữ cảnh băm SHA-256.
 *
 * @param[in,out] t  Trạng thái upload đang hoạt động (tăng `t->done`).
 * @param[in]     f  Frame `FILE_DATA` mượn payload từ `recv_buf`.
 * @return RESULT_OK nếu ghi xong; INTEGRITY_ERROR nếu vượt `t->size`; IO_ERROR nếu ghi/băm lỗi.
 */
static Result save_chunk(struct Transfer *t, const Frame *f) {
    if (t->done + f->len > t->size) return INTEGRITY_ERROR;
    if (fwrite(f->payload, 1, f->len, t->file) != f->len) return IO_ERROR;
    if (EVP_DigestUpdate(t->hash, f->payload, f->len) != 1) return IO_ERROR;
    t->done += f->len;
    return RESULT_OK;
}

/**
 * @brief Kết thúc phép băm SHA-256 của dữ liệu đã nhận và định dạng chuỗi 64 ký tự hex thường.
 *
 * @param[in,out] t    Trạng thái upload chứa ngữ cảnh `EVP_MD_CTX`.
 * @param[out]    hex  Mảng 65 byte nhận chuỗi SHA-256 hex kết thúc `'\0'` (thuộc caller).
 * @return RESULT_OK nếu băm xong; IO_ERROR nếu OpenSSL báo lỗi.
 */
static Result finish_hash(struct Transfer *t, char hex[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(t->hash, digest, &len) != 1) return IO_ERROR;
    for (unsigned int i = 0; i < len; ++i) snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    return RESULT_OK;
}

/**
 * @brief Xử lý `FILE_END {size, sha256}`: kiểm tra đủ byte, đúng hash rồi commit blob và metadata.
 *
 * @param[in,out] c   Kết nối client đang upload.
 * @param[in]     f   Frame `FILE_END` chứa JSON `{size, sha256}`.
 * @param[out]    id  Nhận ID tài nguyên mới tạo khi thành công (thuộc caller).
 * @return RESULT_OK nếu hoàn tất; BAD_REQUEST, INTEGRITY_ERROR, CONFLICT hoặc IO_ERROR.
 */
static Result finish_upload(Client *c, const Frame *f, int64_t *id) {
    struct Transfer *t = c->transfer;
    if (t->result != RESULT_OK) return t->result;

    /* 1. So kích thước và hash client gửi với dữ liệu server thật sự nhận được. */
    cJSON *end = cJSON_ParseWithLength((const char *)f->payload, f->len);
    uint64_t size = 0;
    char hex[65] = "";
    const char *sha256 = json_text(end, "sha256"); /* Lấy chuỗi SHA-256 client gửi trong FILE_END. */
    Result r = BAD_REQUEST;
    if (read_size(end, &size) && sha256 != NULL) { /* Kiểm size hợp lệ trong FILE_END. */
        r = finish_hash(t, hex); /* Kết xuất mã băm SHA-256 64 hex server đã tự tính. */
    }
    if (r == RESULT_OK && (size != t->size || t->done != t->size || strcmp(hex, sha256) != 0)) {
        r = INTEGRITY_ERROR;
    }
    cJSON_Delete(end);
    if (r != RESULT_OK) return r;

    /* 2. Đóng file tạm, chuyển sang storage/blobs. */
    char key[65];
    int closed = fclose(t->file);
    t->file = NULL;
    if (closed != 0 || storage_new_key(key) != RESULT_OK ||     /* Sinh khóa lưu trữ ngẫu nhiên 64 hex. */
        storage_commit_temp(t->temp_path, key) != RESULT_OK)    /* Đổi tên file tạm sang storage/blobs/<key>.bin. */
        return IO_ERROR;
    t->temp_path[0] = '\0';

    /* 3. Thêm file vào DB; từ lúc này file mới hiện trong LIST. Lỗi thì xóa file vừa chuyển. */
    r = IO_ERROR;
    sqlite3_stmt *stmt = db_prepare("INSERT INTO resources(owner_id, parent_id, name, kind, size, " /* Ghi metadata file mới. */
                                    "storage_key, sha256) VALUES(?, ?, ?, 'FILE', ?, ?, ?)");
    if (stmt != NULL) {
        sqlite3_bind_int64(stmt, 1, c->user_id);                 /* Gán chủ file vào `?` thứ 1 (owner_id). */
        sqlite3_bind_int64(stmt, 2, t->parent_id);               /* Gán thư mục chứa vào `?` thứ 2 (parent_id). */
        sqlite3_bind_text(stmt, 3, t->name, -1, SQLITE_TRANSIENT); /* Gán tên file vào `?` thứ 3 (name). */
        sqlite3_bind_int64(stmt, 4, (sqlite3_int64)t->size);     /* Gán kích thước byte vào `?` thứ 4 (size). */
        sqlite3_bind_text(stmt, 5, key, -1, SQLITE_TRANSIENT);   /* Gán khóa blob vật lý vào `?` thứ 5 (storage_key). */
        sqlite3_bind_text(stmt, 6, hex, -1, SQLITE_TRANSIENT);   /* Gán mã SHA-256 vào `?` thứ 6 (sha256). */
        r = db_finish_write(stmt); /* Thực thi INSERT và tự finalize statement. */
    }
    if (r != RESULT_OK) {
        storage_remove_blob(key); /* Xóa blob vừa chuyển nếu ghi SQLite thất bại. */
        return r;
    }
    *id = sqlite3_last_insert_rowid(db_handle()); /* Lấy ID tự tăng vừa tạo của file mới. */
    return RESULT_OK;
}

/**
 * @brief Nhận frame `FILE_DATA` hoặc `FILE_END` của phiên upload hiện tại.
 *
 * Client gửi liên tục không chờ ACK từng khúc. Nếu lỗi giữa chừng, server nhớ lỗi,
 * bỏ qua các khúc còn lại và chỉ trả một RESPONSE ở `FILE_END` để hai bên không lệch thứ tự.
 *
 * @param[in,out] c  Kết nối client gửi frame.
 * @param[in]     f  Frame `FILE_DATA` hoặc `FILE_END` mượn từ `recv_buf`.
 * @return 0 nếu xử lý xong và giữ kết nối; -1 nếu xếp RESPONSE thất bại cần đóng socket.
 */
int transfer_on_frame(Client *c, const Frame *f) {
    struct Transfer *t = c->transfer;
    if (t == NULL || !t->is_upload) {
        return command_respond(c, INVALID_STATE, NULL); /* Chưa UPLOAD_BEGIN hoặc đang download -> trả lỗi INVALID_STATE. */
    }
    if (f->type == FILE_DATA) {
        /* Chưa bị lỗi ở các khúc trước thì mới ghi tiếp; lỗi rồi thì giữ mã lỗi và bỏ qua khúc sau. */
        if (t->result == RESULT_OK) {
            t->result = save_chunk(t, f); /* Kiểm không vượt t->size, ghi khúc vào file tạm và cộng vào SHA-256. */
        }
        return 0; /* Không trả RESPONSE từng khúc; đợi tới FILE_END mới trả một lần. */
    }

    /* FILE_END: kiểm tra, lưu, dọn dẹp rồi trả lời một lần duy nhất. */
    int64_t id = 0;
    Result r = finish_upload(c, f, &id);         /* So size + SHA-256; khớp thì rename file tạm sang storage/blobs/ và INSERT vào SQLite (lấy `id`). */
    transfer_cleanup(c);                         /* Đóng/xóa file tạm (nếu lỗi), giải phóng SHA-256, nhả giữ tên, free `c->transfer`. */
    return command_finish(c, "UPLOAD", r, id);   /* Ghi 1 dòng audit_logs ("UPLOAD") rồi xếp 1 frame RESPONSE cuối (OK + {id} hoặc mã lỗi). */
}

/**
 * @brief Xử lý `DOWNLOAD_BEGIN {id}`: kiểm quyền đọc, giữ khóa `LOCK_READ` và mở blob.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (gán `c->transfer` khi thành công).
 * @param[in]     args  JSON chứa `id` của tệp nguồn.
 * @param[out]    data  Nhận `{state:"READY", name, size, sha256}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY hoặc IO_ERROR.
 */
Result handle_download_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) return UNAUTHENTICATED;

    /* 1. Phải là file và có quyền đọc. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) return BAD_REQUEST; /* Đọc ID file cần tải về. */
    Resource item;
    Result r = resource_get(id, &item); /* Đọc metadata (size, storage_key, sha256) từ DB. */
    if (r != RESULT_OK) return r;
    if (item.kind != RESOURCE_FILE) return BAD_REQUEST;
    r = acl_can(c->user_id, id, ACTION_READ); /* Kiểm quyền đọc trên file và quyền x các thư mục cha. */
    if (r != RESULT_OK) return r;

    /* 2. Khóa đọc: trong lúc tải, lệnh xóa/đổi tên/di chuyển file này nhận BUSY. */
    r = lock_acquire(id, LOCK_READ, (int)(c - clients)); /* Giữ khóa đọc (nhiều người vẫn tải song song được). */
    if (r != RESULT_OK) return r;
    struct Transfer *t = calloc(1, sizeof(*t));
    if (t == NULL) {
        lock_release(id, (int)(c - clients)); /* Nhả khóa đọc khi thiếu RAM. */
        return IO_ERROR;
    }
    c->transfer = t;
    t->resource_id = id;
    t->size = item.size;
    strcpy(t->sha256, item.sha256);
    r = storage_open_blob(item.storage_key, &t->file); /* Mở file blob vật lý trên đĩa ở chế độ "rb". */
    if (r != RESULT_OK) {
        transfer_cleanup(c); /* Nhả khóa đọc và free c->transfer nếu không mở được blob. */
        return IO_ERROR;
    }

    /* 3. Báo tên, kích thước, SHA-256. Dữ liệu do transfer_on_writable() gửi ở các lượt sau. */
    *data = cJSON_CreateObject();
    cJSON_AddStringToObject(*data, "state", "READY");
    cJSON_AddStringToObject(*data, "name", item.name);
    cJSON_AddNumberToObject(*data, "size", (double)item.size);
    cJSON_AddStringToObject(*data, "sha256", item.sha256);
    return RESULT_OK;
}

/**
 * @brief Kiểm tra kết nối có đang download cần theo dõi sự kiện writable trong `select()` không.
 *
 * @param[in] c  Kết nối client cần kiểm tra.
 * @return 1 nếu đang download; 0 nếu không có transfer hoặc đang upload.
 */
int transfer_wants_writable(const Client *c) {
    return c->transfer != NULL && !c->transfer->is_upload;
}

/**
 * @brief Xếp frame `FILE_END {size, sha256}`, dọn trạng thái download, nhả khóa đọc và ghi audit OK.
 *
 * @param[in,out] c  Kết nối client đã gửi hết các khúc dữ liệu download.
 * @return 0 nếu xếp `FILE_END` thành công; -1 nếu hàng đợi gửi thiếu chỗ.
 */
static int finish_download(Client *c) {
    struct Transfer *t = c->transfer;
    char json[160];
    int len = snprintf(json, sizeof(json), "{\"size\":%llu,\"sha256\":\"%s\"}",
                       (unsigned long long)t->size, t->sha256);
    if (frame_enqueue(c, FILE_END, json, (uint32_t)len) < 0) return -1; /* Xếp frame FILE_END chốt tải về vào send_buf. */
    int64_t id = t->resource_id;
    transfer_cleanup(c); /* Đóng file blob, nhả khóa LOCK_READ và free c->transfer. */
    audit_log(c->user_id, "DOWNLOAD", id, RESULT_OK, NULL); /* Ghi 1 dòng nhật ký DOWNLOAD thành công. */
    return 0;
}

/**
 * @brief Đọc và xếp tối đa một khúc `DATA_MAX` byte (hoặc `FILE_END` khi xong) mỗi lượt `select()`.
 *
 * @param[in,out] c  Kết nối client đang download và `send_buf` đủ chỗ cho một frame dữ liệu.
 * @return 0 nếu xếp frame thành công; -1 nếu xếp frame/RESPONSE thất bại cần đóng socket.
 */
int transfer_on_writable(Client *c) {
    struct Transfer *t = c->transfer;
    if (t->done == t->size) return finish_download(c); /* Đã đọc hết file -> gửi FILE_END, nhả khóa và ghi audit. */

    /* Đọc một khúc 64 KiB, khúc cuối có thể ngắn hơn. */
    uint8_t chunk[DATA_MAX];
    uint64_t left = t->size - t->done;
    size_t want = DATA_MAX;
    if (left < DATA_MAX) {
        want = (size_t)left;
    }
    if (fread(chunk, 1, want, t->file) != want) {
        /* File trên đĩa hỏng hoặc ngắn hơn trong DB: gửi RESPONSE lỗi thay cho FILE_END. */
        int64_t id = t->resource_id;
        transfer_cleanup(c); /* Đóng file, nhả khóa đọc và free c->transfer. */
        return command_finish(c, "DOWNLOAD", IO_ERROR, id); /* Ghi audit lỗi và xếp RESPONSE báo IO_ERROR. */
    }
    t->done += want;
    return frame_enqueue(c, FILE_DATA, chunk, (uint32_t)want); /* Xếp khúc 64 KiB (5B header + data) vào send_buf. */
}

/**
 * @brief Xử lý `CANCEL {}`: hủy lượt truyền đang chạy, ghi audit lỗi và giữ kết nối mở.
 *
 * @param[in,out] c     Kết nối client đang có `c->transfer != NULL`.
 * @return RESULT_OK khi hủy xong; UNAUTHENTICATED nếu chưa đăng nhập; INVALID_STATE nếu không có transfer.
 */
Result handle_cancel(Client *c) {
    if (!c->authenticated) return UNAUTHENTICATED;
    if (c->transfer == NULL) return INVALID_STATE;
    transfer_abort(c); /* Ghi audit IO_ERROR rồi dọn tệp tạm / nhả khóa / free c->transfer. */
    return RESULT_OK;
}
