#include "storage.h"
#include <errno.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Tạo 3 thư mục lưu trữ: storage, storage/tmp (file tạm), storage/blobs (file chính). */
Result storage_init(void) {
    const char *dirs[] = {"storage", "storage/tmp", "storage/blobs"};
    for (int i = 0; i < 3; ++i) {
        if (mkdir(dirs[i], 0700) != 0 && errno != EEXIST) {
            return IO_ERROR;
        }
    }
    return RESULT_OK;
}

/* Sinh 32 byte ngẫu nhiên rồi đổi thành chuỗi 64 ký tự hex làm tên file vật lý. */
Result storage_new_key(char out[65]) {
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        return IO_ERROR;
    }
    const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[2 * i] = hex[raw[i] >> 4];
        out[2 * i + 1] = hex[raw[i] & 0x0F];
    }
    out[64] = '\0';
    return RESULT_OK;
}

/* Tạo 1 file tạm mới trong storage/tmp/ bằng mkstemp() và trả về FILE* để ghi. */
Result storage_make_temp(char *path, size_t capacity, FILE **out) {
    const char *tpl = "storage/tmp/file-XXXXXX";
    if (path == NULL || out == NULL || capacity <= strlen(tpl)) {
        return BAD_REQUEST;
    }
    strcpy(path, tpl);
    int fd = mkstemp(path);
    if (fd < 0) {
        return IO_ERROR;
    }
    FILE *f = fdopen(fd, "w+b");
    if (f == NULL) {
        close(fd);
        unlink(path);
        return IO_ERROR;
    }
    *out = f;
    return RESULT_OK;
}

/* Chuyển file tạm (đã đóng) thành file chính `storage/blobs/<key>.bin`. */
Result storage_commit_temp(const char *temp_path, const char *key) {
    char dest[128];
    snprintf(dest, sizeof(dest), "storage/blobs/%s.bin", key);
    return (rename(temp_path, dest) == 0) ? RESULT_OK : IO_ERROR;
}

/* Mở file `storage/blobs/<key>.bin` ở chế độ chỉ đọc ("rb"). */
Result storage_open_blob(const char *storage_key, FILE **out) {
    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", storage_key);
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
    }
    *out = f;
    return RESULT_OK;
}

/* Xóa file `storage/blobs/<key>.bin` khỏi đĩa. */
Result storage_remove_blob(const char *key) {
    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}

/* Xóa file tạm trong `storage/tmp/`. */
Result storage_remove_temp(const char *path) {
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return (errno == ENOENT) ? NOT_FOUND : IO_ERROR;
}
