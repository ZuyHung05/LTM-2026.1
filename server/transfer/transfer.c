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

/* ==================== 1. Trạng thái và dọn dẹp ==================== */

/* Trạng thái của một lần truyền; mỗi kết nối có tối đa một lần truyền tại một thời điểm. */
struct Transfer {
    int is_upload;
    FILE *file;
    uint64_t size; /* Kích thước cả file (64-bit để hỗ trợ file > 4 GB, tới 30 GB+). */
    uint64_t done; /* Số byte đã nhận (upload) hoặc đã đọc để gửi (download). */
    Result result; /* Lỗi phát sinh khi đang nhận; giữ lại để báo lúc gặp FILE_END. */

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
    /* Bước 1: Kiểm tra nếu không có lượt truyền nào đang chạy thì thoát ngay. */
    struct Transfer *t = c->transfer;
    if (t == NULL) {
        return;
    }
    int slot = (int)(c - clients); /* Phép trừ con trỏ: lấy chỉ số slot (0..29) trong mảng clients. */
    /* Bước 2: Đóng file đĩa (tệp tạm .part hoặc tệp blob đang đọc). */
    if (t->file != NULL) {
        fclose(t->file);
    }
    /* Bước 3: Dọn tài nguyên theo chiều truyền (Upload: hủy SHA + xóa .part + nhả tên; Download: nhả khóa). */
    if (t->is_upload) {
        EVP_MD_CTX_free(t->hash);        /* Giải phóng bộ nhớ ngữ cảnh băm SHA-256 của OpenSSL. */
        if (t->temp_path[0] != '\0') {   /* Khác rỗng nghĩa là chưa rename sang blobs/ -> xóa file tạm. */
            storage_remove_temp(t->temp_path);
        }
        reservation_release(t->parent_id, t->name, slot); /* Nhả tên đã giữ chỗ trong RAM. */
    } else {
        lock_release(t->resource_id, slot); /* Nhả khóa đọc LOCK_READ để cho phép sửa/xóa lại. */
    }
    /* Bước 4: Giải phóng struct Transfer và xóa con trỏ trên kết nối. */
    free(t);
    c->transfer = NULL; /* Đánh dấu kết nối đã rảnh, sẵn sàng nhận lệnh điều khiển tiếp theo. */
}

/**
 * @brief Bỏ dở lần truyền (mất kết nối, LOGOUT, CANCEL): ghi audit đúng tên thao tác rồi dọn.
 *
 * @param[in,out] c  Kết nối client có lượt truyền đang bị hủy giữa chừng.
 */
void transfer_abort(Client *c) {
    struct Transfer *t = c->transfer;
    if (t == NULL) {
        return;
    }
    if (t->is_upload) {
        audit_log(c->user_id, "UPLOAD", 0, IO_ERROR, NULL);
    } else {
        audit_log(c->user_id, "DOWNLOAD", t->resource_id, IO_ERROR, NULL);
    }
    transfer_cleanup(c);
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
    /* JSON lưu số dạng double IEEE-754, chỉ chính xác tuyệt đối tới 2^53 - 1 (~9 triệu GB). */
    if (!cJSON_IsNumber(item) || item->valuedouble < 0 || item->valuedouble > 9007199254740991.0) {
        return 0;
    }
    *size = (uint64_t)item->valuedouble;
    return (double)*size == item->valuedouble; /* Ép ngược lại để loại số thập phân lẻ (vd 12.5). */
}

/* ==================== 2. Tải file lên (Upload) ==================== */

/**
 * @brief Xử lý UPLOAD_BEGIN `{parent_id?, name, size}`: kiểm quyền, giữ tên, mở file tạm.
 *
 * File chưa xuất hiện trong LIST cho tới khi `FILE_END` được kiểm tra và commit thành công.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (gán `c->transfer` khi thành công).
 * @param[in]     args  JSON chứa `parent_id?`, `name`, `size`.
 * @param[out]    data  Nhận `{state:"READY"}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, FORBIDDEN, NOT_FOUND, CONFLICT, BUSY, IO_ERROR.
 */
Result handle_upload_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Đọc tham số; nếu không gửi parent_id thì dùng thư mục đang đứng (cwd_id). */
    int64_t parent_id = 0;
    uint64_t size = 0;
    const char *name = json_text(args, "name");
    if (!optional_id(args, "parent_id", c->cwd_id, &parent_id) || !resource_valid_name(name) ||
        !read_size(args, &size)) {
        return BAD_REQUEST;
    }

    /* 2. Kiểm quyền tạo (w+x trên cha) và giữ tên để hai người không upload trùng nhau. */
    int slot = (int)(c - clients); /* Vị trí slot của kết nối hiện tại trong mảng clients[]. */
    Result r = acl_can(c->user_id, parent_id, ACTION_CREATE);
    if (r != RESULT_OK) {
        return r;
    }
    r = resource_reserve_name(parent_id, name, slot); /* Kiểm trùng DB + giữ chỗ tên trong RAM. */
    if (r != RESULT_OK) {
        return r;
    }

    /* 3. Tạo trạng thái truyền; từ đây mọi lỗi chỉ cần gọi transfer_cleanup(). */
    struct Transfer *t = calloc(1, sizeof(*t)); /* calloc đặt 0 toàn bộ -> t->result = RESULT_OK. */
    if (t == NULL) {
        reservation_release(parent_id, name, slot);
        return IO_ERROR;
    }
    c->transfer = t;
    t->is_upload = 1;
    t->size = size;
    t->parent_id = parent_id;
    strcpy(t->name, name); /* resource_valid_name đã bảo đảm độ dài <= 255 byte. */

    /* 4. Khởi tạo ngữ cảnh băm SHA-256 cuốn chiếu và mở tệp tạm trong storage/tmp/. */
    t->hash = EVP_MD_CTX_new(); /* Cấp phát bộ băm OpenSSL để cộng dồn SHA-256 theo từng khúc. */
    if (t->hash == NULL || EVP_DigestInit_ex(t->hash, EVP_sha256(), NULL) != 1 ||
        storage_make_temp(t->temp_path, sizeof(t->temp_path), &t->file) != RESULT_OK) { /* mkstemp. */
        transfer_cleanup(c);
        return IO_ERROR;
    }

    /* 5. Báo READY để client bắt đầu bơm các frame FILE_DATA. */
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
    /* 1. Chặn ngay nếu client gửi vượt số byte đã khai báo ở UPLOAD_BEGIN (tránh làm đầy đĩa). */
    if (t->done + f->len > t->size) {
        return INTEGRITY_ERROR;
    }
    /* 2. Ghi thẳng khúc 64 KiB xuống tệp tạm trên đĩa để không giữ dữ liệu file trong RAM. */
    if (fwrite(f->payload, 1, f->len, t->file) != f->len) {
        return IO_ERROR;
    }
    /* 3. Cộng dồn SHA-256 ngay trên khúc vừa nhận để lúc xong không phải đọc lại file 30 GB. */
    if (EVP_DigestUpdate(t->hash, f->payload, f->len) != 1) {
        return IO_ERROR;
    }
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
    if (EVP_DigestFinal_ex(t->hash, digest, &len) != 1) { /* Chốt 32 byte kết quả băm SHA-256. */
        return IO_ERROR;
    }
    for (unsigned int i = 0; i < len; ++i) {
        snprintf(hex + 2 * i, 3, "%02x", digest[i]); /* Đổi từng byte nhị phân sang 2 ký tự hex. */
    }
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
    if (t->result != RESULT_OK) { /* Nếu có khúc FILE_DATA trước đó bị lỗi -> báo lỗi đó ngay. */
        return t->result;
    }

    /* 1. Đối chiếu cả tổng số byte và mã SHA-256 client gửi với dữ liệu server thực nhận. */
    cJSON *end =
        cJSON_ParseWithLength((const char *)f->payload, f->len); /* Parse theo len (không có '\0'). */
    uint64_t size = 0;
    char hex[65] = "";
    const char *sha256 = json_text(end, "sha256");
    Result r = BAD_REQUEST;
    if (read_size(end, &size) && sha256 != NULL) {
        r = finish_hash(t, hex); /* Tính chuỗi SHA-256 thực tế server đã băm từ đầu tới cuối. */
    }
    if (r == RESULT_OK && (size != t->size || t->done != t->size || strcmp(hex, sha256) != 0)) {
        r = INTEGRITY_ERROR; /* Thiếu byte hoặc lệch dù chỉ 1 bit SHA-256 -> từ chối lưu. */
    }
    cJSON_Delete(end);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Đóng tệp tạm rồi đổi tên nguyên tử sang storage/blobs/<key>.bin. */
    char key[65];
    int closed = fclose(t->file); /* Kiểm fclose == 0 để bắt lỗi đầy đĩa lúc xả buffer cuối. */
    t->file = NULL;
    if (closed != 0 || storage_new_key(key) != RESULT_OK ||
        storage_commit_temp(t->temp_path, key) != RESULT_OK) { /* rename() sang thư mục blobs/. */
        return IO_ERROR;
    }
    t->temp_path[0] = '\0'; /* Xóa đường dẫn tạm để cleanup không xóa nhầm file đã commit. */

    /* 3. Ghi metadata vào bảng resources; từ lúc này file mới hiện trong LIST.
     *    Nếu ghi SQLite lỗi thì xóa blob vừa chuyển để không để lại file mồ côi trên đĩa. */
    r = IO_ERROR;
    sqlite3_stmt *stmt = db_prepare("INSERT INTO resources(owner_id, parent_id, name, kind, size, "
                                    "storage_key, sha256) VALUES(?, ?, ?, 'FILE', ?, ?, ?)");
    if (stmt != NULL) {
        sqlite3_bind_int64(stmt, 1, c->user_id);
        sqlite3_bind_int64(stmt, 2, t->parent_id);
        sqlite3_bind_text(stmt, 3, t->name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, (sqlite3_int64)t->size);
        sqlite3_bind_text(stmt, 5, key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, hex, -1, SQLITE_TRANSIENT);
        r = db_finish_write(stmt);
    }
    if (r != RESULT_OK) {
        storage_remove_blob(key); /* Xóa blob trên đĩa nếu ghi DB thất bại (chống rác mồ côi). */
        return r;
    }
    *id = sqlite3_last_insert_rowid(db_handle()); /* Lấy ID dòng vừa INSERT trả về cho client. */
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
        return command_respond(c, INVALID_STATE, NULL);
    }
    if (f->type == FILE_DATA) {
        /* Chỉ ghi tiếp khi chưa có lỗi; nếu đã lỗi thì nuốt nốt các khúc sau chờ FILE_END. */
        if (t->result == RESULT_OK) {
            t->result = save_chunk(t, f);
        }
        return 0;
    }

    /* FILE_END: đối chiếu toàn vẹn, lưu DB, dọn trạng thái rồi trả đúng một RESPONSE cuối. */
    int64_t id = 0;
    Result r = finish_upload(c, f, &id);
    transfer_cleanup(c);
    return command_finish(c, "UPLOAD", r, id);
}

/* ==================== 3. Tải file xuống (Download) và hủy ==================== */

/**
 * @brief Xử lý `DOWNLOAD_BEGIN {id}`: kiểm quyền đọc, giữ khóa `LOCK_READ` và mở blob.
 *
 * @param[in,out] c     Kết nối client đã đăng nhập (gán `c->transfer` khi thành công).
 * @param[in]     args  JSON chứa `id` của tệp nguồn.
 * @param[out]    data  Nhận `{state:"READY", name, size, sha256}` (caller giải phóng).
 * @return RESULT_OK, UNAUTHENTICATED, BAD_REQUEST, NOT_FOUND, FORBIDDEN, BUSY hoặc IO_ERROR.
 */
Result handle_download_begin(Client *c, const cJSON *args, cJSON **data) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }

    /* 1. Kiểm tra mục tồn tại, đúng là FILE và người gọi có quyền đọc. */
    int64_t id = 0;
    if (!json_id(args, "id", &id)) {
        return BAD_REQUEST;
    }
    Resource item;
    Result r = resource_get(id, &item);
    if (r != RESULT_OK) {
        return r;
    }
    if (item.kind != RESOURCE_FILE) {
        return BAD_REQUEST;
    }
    r = acl_can(c->user_id, id, ACTION_READ);
    if (r != RESULT_OK) {
        return r;
    }

    /* 2. Giữ khóa đọc LOCK_READ: nhiều client vẫn tải chung được, nhưng xóa/đổi tên/di chuyển
     *    sẽ bị chặn bằng mã lỗi BUSY cho tới khi tải xong. */
    int slot = (int)(c - clients);
    r = lock_acquire(id, LOCK_READ, slot); /* Cấp khóa đọc chia sẻ; đang bị khóa ghi sẽ trả BUSY. */
    if (r != RESULT_OK) {
        return r;
    }
    struct Transfer *t = calloc(1, sizeof(*t)); /* is_upload mặc định = 0 (chiều Download). */
    if (t == NULL) {
        lock_release(id, slot);
        return IO_ERROR;
    }
    c->transfer = t;
    t->resource_id = id;
    t->size = item.size;
    strcpy(t->sha256, item.sha256);
    r = storage_open_blob(item.storage_key, &t->file); /* Mở file nhị phân trong storage/blobs/. */
    if (r != RESULT_OK) {
        transfer_cleanup(c);
        return IO_ERROR;
    }

    /* 3. Báo tên, kích thước và SHA-256; các khúc FILE_DATA sẽ do vòng select() bơm dần. */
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
 * @brief Xếp frame `FILE_END {size, sha256}`, dọn trạng thái download, nhả khóa và ghi audit OK.
 *
 * @param[in,out] c  Kết nối client đã gửi hết các khúc dữ liệu download.
 * @return 0 nếu xếp `FILE_END` thành công; -1 nếu hàng đợi gửi thiếu chỗ.
 */
static int finish_download(Client *c) {
    struct Transfer *t = c->transfer;
    char json[160];
    int len = snprintf(json, sizeof(json), "{\"size\":%llu,\"sha256\":\"%s\"}",
                       (unsigned long long)t->size, t->sha256);
    if (frame_enqueue(c, FILE_END, json, (uint32_t)len) < 0) {
        return -1;
    }
    int64_t id = t->resource_id;
    transfer_cleanup(c);
    audit_log(c->user_id, "DOWNLOAD", id, RESULT_OK, NULL);
    return 0;
}

/**
 * @brief Đọc và xếp tối đa một khúc `DATA_MAX` byte (hoặc `FILE_END` khi xong) mỗi lượt `select()`.
 *
 * @param[in,out] c  Kết nối client đang download và `send_buf` đủ chỗ cho một frame dữ liệu.
 * @return 0 nếu xếp frame thành công; -1 nếu xếp frame/RESPONSE thất bại cần đóng socket.
 */
int transfer_on_writable(Client *c) {
    /* Bước 1: Nếu đã đọc và đẩy đủ toàn bộ size byte thì chuyển sang gửi FILE_END kết thúc. */
    struct Transfer *t = c->transfer;
    if (t->done == t->size) {
        return finish_download(c);
    }

    /* Bước 2: Tính kích thước khúc cần đọc (tối đa 64 KiB) rồi fread vào mảng cục bộ trên stack. */
    uint8_t chunk[DATA_MAX];
    uint64_t left = t->size - t->done;
    size_t want = DATA_MAX;
    if (left < DATA_MAX) {
        want = (size_t)left;
    }
    if (fread(chunk, 1, want, t->file) != want) {
        /* Bước 2b: File trên đĩa hỏng hoặc ngắn hơn metadata -> dọn khóa và báo IO_ERROR. */
        int64_t id = t->resource_id;
        transfer_cleanup(c);
        return command_finish(c, "DOWNLOAD", IO_ERROR, id);
    }
    /* Bước 3: Cộng bộ đếm done và xếp 1 frame FILE_DATA vào send_buf để select() gửi dần. */
    t->done += want;
    return frame_enqueue(c, FILE_DATA, chunk, (uint32_t)want);
}

/**
 * @brief Xử lý `CANCEL {}`: hủy lượt truyền đang chạy, ghi audit lỗi và giữ kết nối mở.
 *
 * @param[in,out] c  Kết nối client đang có `c->transfer != NULL`.
 * @return RESULT_OK khi hủy xong; UNAUTHENTICATED nếu chưa đăng nhập; INVALID_STATE nếu không có.
 */
Result handle_cancel(Client *c) {
    if (!c->authenticated) {
        return UNAUTHENTICATED;
    }
    if (c->transfer == NULL) {
        return INVALID_STATE;
    }
    transfer_abort(c);
    return RESULT_OK;
}
