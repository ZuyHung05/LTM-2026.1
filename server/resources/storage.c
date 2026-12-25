#include "storage.h"
#include <errno.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Tạo các thư mục lưu trữ runtime (`storage`, `storage/tmp`, `storage/blobs`).
 *
 * @return RESULT_OK nếu tạo thành công hoặc thư mục đã tồn tại; IO_ERROR nếu `mkdir()` lỗi.
 */
Result storage_init(void) {
    const char *dirs[] = {"storage", "storage/tmp", "storage/blobs"};
    for (int i = 0; i < 3; ++i) {
        if (mkdir(dirs[i], 0700) != 0 && errno != EEXIST) {
            return IO_ERROR;
        }
    }
    return RESULT_OK;
}

/**
 * @brief Sinh khóa lưu trữ ngẫu nhiên 64 ký tự hex từ 32 byte `RAND_bytes()`.
 *
 * @param[out] out  Mảng 65 byte nhận chuỗi khóa hex kết thúc `'\0'` (thuộc caller).
 * @return RESULT_OK nếu sinh thành công; IO_ERROR nếu `RAND_bytes()` thất bại.
 */
Result storage_new_key(char out[65]) {
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        return IO_ERROR;
    }
    for (int i = 0; i < 32; ++i) {
        snprintf(out + 2 * i, 3, "%02x", raw[i]);
    }
    return RESULT_OK;
}

/**
 * @brief Tạo tệp tạm duy nhất trong `storage/tmp/` bằng `mkstemp()` và mở ở chế độ `w+b`.
 *
 * Caller sở hữu con trỏ `*out` (chịu trách nhiệm `fclose()`) và tự dọn tệp tạm nếu hủy.
 *
 * @param[out] path      Bộ đệm nhận đường dẫn tệp tạm đã tạo (thuộc caller).
 * @param[in]  capacity  Kích thước bộ đệm `path` tính theo byte.
 * @param[out] out       Nhận `FILE*` mở để đọc/ghi nhị phân.
 * @return RESULT_OK nếu thành công; BAD_REQUEST nếu tham số sai/quá nhỏ; IO_ERROR nếu lỗi OS.
 */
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

/**
 * @brief Chuyển tệp tạm (đã `fclose()`) thành blob chính `storage/blobs/<key>.bin` bằng `rename()`.
 *
 * @param[in] temp_path  Đường dẫn tệp tạm trong `storage/tmp/`.
 * @param[in] key        Khóa lưu trữ 64 ký tự hex của blob đích.
 * @return RESULT_OK nếu đổi tên thành công; IO_ERROR nếu `rename()` thất bại.
 */
Result storage_commit_temp(const char *temp_path, const char *key) {
    char dest[128];
    snprintf(dest, sizeof(dest), "storage/blobs/%s.bin", key);
    if (rename(temp_path, dest) == 0) {
        return RESULT_OK;
    }
    return IO_ERROR;
}

/**
 * @brief Mở blob vật lý `storage/blobs/<key>.bin` ở chế độ chỉ đọc nhị phân (`"rb"`).
 *
 * Caller chịu trách nhiệm gọi `fclose(*out)` sau khi đọc xong.
 *
 * @param[in]  storage_key  Khóa lưu trữ của blob.
 * @param[out] out          Con trỏ nhận `FILE*` khi mở thành công.
 * @return RESULT_OK nếu mở được; NOT_FOUND nếu tệp không tồn tại (`ENOENT`); IO_ERROR nếu lỗi khác.
 */
Result storage_open_blob(const char *storage_key, FILE **out) {
    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", storage_key);
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        if (errno == ENOENT) {
            return NOT_FOUND;
        }
        return IO_ERROR;
    }
    *out = f;
    return RESULT_OK;
}

/**
 * @brief Xóa tệp blob vật lý `storage/blobs/<key>.bin` khỏi đĩa bằng `unlink()`.
 *
 * @param[in] key  Khóa lưu trữ của blob cần xóa.
 * @return RESULT_OK nếu xóa xong; NOT_FOUND nếu tệp không tồn tại; IO_ERROR nếu `unlink()` lỗi.
 */
Result storage_remove_blob(const char *key) {
    char path[128];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    if (errno == ENOENT) {
        return NOT_FOUND;
    }
    return IO_ERROR;
}

/**
 * @brief Xóa một tệp tạm trong `storage/tmp/` bằng `unlink()`.
 *
 * @param[in] path  Đường dẫn tệp tạm cần xóa.
 * @return RESULT_OK nếu xóa xong; NOT_FOUND nếu không tồn tại; IO_ERROR nếu `unlink()` lỗi.
 */
Result storage_remove_temp(const char *path) {
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    if (errno == ENOENT) {
        return NOT_FOUND;
    }
    return IO_ERROR;
}
