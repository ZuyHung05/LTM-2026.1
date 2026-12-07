#include "storage.h"
#include "../database/db.h"
#include <dirent.h>
#include <errno.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Tạo các thư mục lưu trữ file vật lý trên đĩa khi server khởi động.
 *        - storage/tmp   : chứa file tạm đang upload hoặc đang copy dở.
 *        - storage/blobs : chứa nội dung file thật đã hoàn tất (đặt tên theo storage_key).
 *        - storage/trash : vùng rác tạm dùng khi xóa file (Ngày 4).
 *
 * [Caller]: Hàm main() trong server/main.c gọi 1 lần lúc khởi động (sau db_open).
 *
 * @return RESULT_OK nếu tạo xong (hoặc thư mục đã tồn tại sẵn), IO_ERROR nếu mkdir lỗi.
 */
Result storage_init(void) {
    const char *dirs[] = {"storage", "storage/tmp", "storage/blobs", "storage/trash"};
    for (int i = 0; i < 4; ++i) {
        /* mkdir trả 0 là tạo mới thành công; nếu errno == EEXIST nghĩa là thư mục đã có sẵn -> bỏ qua. */
        if (mkdir(dirs[i], 0700) != 0 && errno != EEXIST) {
            return IO_ERROR;
        }
    }
    return RESULT_OK;
}

/**
 * @brief Sinh một storage_key ngẫu nhiên dài 64 ký tự hex dùng làm tên file vật lý trong storage/blobs/.
 *        Server tự đặt tên file trên đĩa theo key này thay vì tên do user nhập, để RENAME/MOVE
 *        chỉ cần sửa metadata trong SQLite mà không phải đụng vào ổ đĩa.
 *
 * [Caller]: Module upload (Hoàng) hoặc copy (Ngày 4) gọi trước khi chuyển file tạm sang storage/blobs/.
 *
 * @param[out] out Mảng ít nhất 65 byte do caller cấp (64 ký tự hex + '\0').
 * @return RESULT_OK nếu sinh thành công, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result storage_new_key(char out[65]) {
    if (out == NULL) {
        return BAD_REQUEST;
    }

    /* Bước 1: Sinh 32 byte ngẫu nhiên bằng OpenSSL. */
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        return IO_ERROR;
    }

    /* Bước 2: Đổi mỗi byte thành 2 ký tự hex (32 byte -> 64 ký tự '0'..'9','a'..'f'). */
    const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[2 * i] = hex[raw[i] >> 4];
        out[2 * i + 1] = hex[raw[i] & 0x0F];
    }
    out[64] = '\0';
    return RESULT_OK;
}

/**
 * @brief Tạo một file tạm rỗng mới trong thư mục `storage/tmp/` và mở sẵn FILE* để ghi dữ liệu.
 *
 * [Caller]: Module upload (Hoàng) hoặc copy (Ngày 4) gọi khi bắt đầu ghi dữ liệu file mới.
 *           Caller sở hữu FILE* trả về qua `*out` và phải tự gọi fclose() khi ghi xong.
 *
 * @param[out] path     Buffer nhận đường dẫn file tạm vừa tạo (ví dụ "storage/tmp/file-Ab12Xy").
 * @param[in]  capacity Kích thước buffer `path` (cần ít nhất 24 byte).
 * @param[out] out      Con trỏ nhận FILE* mở ở chế độ ghi/đọc nhị phân ("w+b").
 * @return RESULT_OK nếu tạo thành công, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result storage_make_temp(char *path, size_t capacity, FILE **out) {
    const char *pattern = "storage/tmp/file-XXXXXX";
    if (path == NULL || out == NULL || capacity <= strlen(pattern)) {
        return BAD_REQUEST;
    }
    *out = NULL;

    /* Bước 1: Chép mẫu tên vào `path`; mkstemp() tự thay 6 chữ X bằng ký tự ngẫu nhiên không trùng
     * và mở luôn file đó trả về file descriptor `fd`. */
    strcpy(path, pattern);
    int fd = mkstemp(path);
    if (fd < 0) {
        return IO_ERROR;
    }

    /* Bước 2: Bọc `fd` thành con trỏ `FILE *` để caller dùng fread()/fwrite() cho tiện. */
    FILE *file = fdopen(fd, "w+b");
    if (file == NULL) {
        close(fd);
        unlink(path);
        return IO_ERROR;
    }
    *out = file;
    return RESULT_OK;
}

/**
 * @brief Chuyển file tạm (đã ghi xong và đóng FILE*) sang thư mục chính `storage/blobs/<key>.bin`.
 *
 * [Caller]: Module upload hoặc copy gọi sau khi đã ghi đủ byte và kiểm tra hash xong,
 *           ngay trước khi gọi resource_commit_upload() lưu metadata vào SQLite.
 *
 * @param[in] temp_path Đường dẫn file tạm do storage_make_temp() trả về.
 * @param[in] key       Chuỗi storage_key 64 ký tự do storage_new_key() sinh ra.
 * @return RESULT_OK nếu di chuyển thành công, BAD_REQUEST/IO_ERROR nếu lỗi.
 */
Result storage_commit_temp(const char *temp_path, const char *key) {
    if (temp_path == NULL || key == NULL || key[0] == '\0') {
        return BAD_REQUEST;
    }

    /* Tạo đường dẫn đích `storage/blobs/<key>.bin` và di chuyển file tạm sang bằng rename(). */
    char dest[128];
    snprintf(dest, sizeof(dest), "storage/blobs/%s.bin", key);
    if (rename(temp_path, dest) != 0) {
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief Mở một file blob đã lưu trong `storage/blobs/<key>.bin` ở chế độ chỉ đọc ("rb").
 *
 * [Caller]: Module download (Hoàng) hoặc copy (Ngày 4) gọi để đọc nội dung file gửi đi/sao chép.
 *           Caller phải tự fclose(*out) sau khi đọc xong.
 *
 * @param[in]  storage_key Key của file lấy từ cột `storage_key` trong bảng `resources`.
 * @param[out] out         Con trỏ nhận FILE* chỉ đọc.
 * @return RESULT_OK nếu mở thành công, NOT_FOUND nếu không thấy file trên đĩa, IO_ERROR nếu lỗi khác.
 */
Result storage_open_blob(const char *storage_key, FILE **out) {
    if (storage_key == NULL || storage_key[0] == '\0' || out == NULL) {
        return BAD_REQUEST;
    }
    *out = NULL;

    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", storage_key);
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
    }
    *out = file;
    return RESULT_OK;
}

/**
 * @brief Xóa file vật lý trong `storage/blobs/<key>.bin`.
 *
 * [Caller]: Module upload gọi để dọn blob nếu bước lưu SQLite thất bại, hoặc test_storage gọi.
 *
 * @param[in] key Storage key của file cần xóa.
 * @return RESULT_OK nếu xóa xong, NOT_FOUND nếu file không tồn tại, IO_ERROR nếu lỗi khác.
 */
Result storage_remove_blob(const char *key) {
    if (key == NULL || key[0] == '\0') {
        return BAD_REQUEST;
    }
    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Xóa một file tạm trong `storage/tmp/` (caller phải fclose FILE* trước khi gọi).
 *
 * [Caller]: Module upload/copy gọi khi hủy giữa chừng hoặc gặp lỗi để không để lại file rác.
 */
Result storage_remove_temp(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return BAD_REQUEST;
    }
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/* ==================== PHẦN NGÀY 4: QUẢN LÝ TRASH KHI DELETE ==================== */

/**
 * @brief (Ngày 4) Chuyển blob vào `storage/trash/` trước khi DELETE dòng metadata trong SQLite.
 * [Caller]: resource_delete() gọi để nếu DB ROLLBACK thì vẫn khôi phục được file gốc.
 */
Result storage_trash_blob(const char *key) {
    if (key == NULL || key[0] == '\0') {
        return BAD_REQUEST;
    }
    char source[128], target[128];
    snprintf(source, sizeof(source), "storage/blobs/%s.bin", key);
    snprintf(target, sizeof(target), "storage/trash/%s.bin", key);
    if (rename(source, target) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief (Ngày 4) Phục hồi blob từ `storage/trash/` về lại `storage/blobs/` khi DELETE DB thất bại.
 * [Caller]: resource_delete() hoặc storage_recover_trash() gọi.
 */
Result storage_restore_blob(const char *key) {
    if (key == NULL || key[0] == '\0') {
        return BAD_REQUEST;
    }
    char source[128], target[128];
    snprintf(source, sizeof(source), "storage/trash/%s.bin", key);
    snprintf(target, sizeof(target), "storage/blobs/%s.bin", key);
    if (rename(source, target) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief (Ngày 4) Xóa hẳn file trong `storage/trash/` sau khi DELETE metadata đã COMMIT thành công.
 * [Caller]: resource_delete() hoặc storage_recover_trash() gọi.
 */
Result storage_remove_trash(const char *key) {
    if (key == NULL || key[0] == '\0') {
        return BAD_REQUEST;
    }
    char path[128];
    snprintf(path, sizeof(path), "storage/trash/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief (Ngày 4) Quét thư mục `storage/trash/` lúc khởi động server:
 *        - Nếu SQLite vẫn còn metadata trỏ tới key đó -> phục hồi về `storage/blobs/`.
 *        - Nếu SQLite đã xóa metadata -> xóa hẳn file trong `storage/trash/`.
 * [Caller]: main() gọi lúc khởi động sau storage_init().
 */
Result storage_recover_trash(void) {
    DIR *directory = opendir("storage/trash");
    if (directory == NULL) {
        return IO_ERROR;
    }

    Result result = RESULT_OK;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        size_t len = strlen(entry->d_name);
        if (len != 68 || strcmp(entry->d_name + 64, ".bin") != 0) {
            result = IO_ERROR;
            break;
        }
        char key[65];
        memcpy(key, entry->d_name, 64);
        key[64] = '\0';

        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db_handle(), "SELECT 1 FROM resources WHERE storage_key = ?", -1,
                               &stmt, NULL) != SQLITE_OK) {
            result = IO_ERROR;
            break;
        }
        sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
        int step = sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        if (step == SQLITE_ROW) {
            result = storage_restore_blob(key);
        } else if (step == SQLITE_DONE) {
            result = storage_remove_trash(key);
        } else {
            result = IO_ERROR;
        }
        if (result != RESULT_OK) {
            break;
        }
    }
    closedir(directory);
    return result;
}
