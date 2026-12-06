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
 * @brief Tạo thư mục storage cố định; nhận thư mục đã có, từ chối file cùng tên.
 * Trả OK/IO_ERROR; không đổi cwd.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_init(void) {
    const char *paths[] = {"storage", "storage/tmp", "storage/blobs", "storage/trash"};
    size_t i = 0;
    while (i < 4) {
        if (mkdir(paths[i], 0700) != 0 && errno != EEXIST) {
            return IO_ERROR;
        }
        struct stat st;
        if (stat(paths[i], &st) != 0 || !S_ISDIR(st.st_mode)) {
            return IO_ERROR;
        }
        i++;
    }
    return RESULT_OK;
}

/**
 * @brief Sinh 32 byte ngẫu nhiên qua OpenSSL và mã hóa hex cho tên blob.
 * out thuộc caller, cần 65 byte; trả OK/IO_ERROR.
 * @param[in] out vùng kết quả thuộc caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_new_key(char out[65]) {
    if (!out) {
        return BAD_REQUEST;
    }
    unsigned char raw[32];
    const char hex[] = "0123456789abcdef";
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        return IO_ERROR;
    }
    size_t i = 0;
    while (i < 32) {
        out[2 * i] = hex[raw[i] >> 4];
        out[2 * i + 1] = hex[raw[i] & 15];
        i++;
    }
    out[64] = '\0';
    return RESULT_OK;
}

/**
 * @brief Tạo temp độc lập bằng mkstemp; caller sở hữu FILE* và phải fclose.
 * path cần đủ 24 byte; lỗi tự close/unlink temp.
 * @param[in] path đường dẫn tạm.
 * @param[in] capacity sức chứa buffer.
 * @param[out] out vùng kết quả thuộc caller.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_make_temp(char *path, size_t capacity, FILE **out) {
    const char *pattern = "storage/tmp/file-XXXXXX";
    if (!path || !out || capacity <= strlen(pattern)) {
        return BAD_REQUEST;
    }
    *out = NULL;
    strcpy(path, pattern);
    int fd = mkstemp(path);
    if (fd < 0) {
        return IO_ERROR;
    }
    FILE *file = fdopen(fd, "w+b");
    if (!file) {
        close(fd);
        unlink(path);
        return IO_ERROR;
    }
    *out = file;
    return RESULT_OK;
}

/**
 * @brief Chỉ chấp nhận key 64 hex để không nhận path từ client.
 * @param[in] key storage key do server tạo.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
static int valid_key(const char *key) {
    return key != NULL && strlen(key) == 64 && strspn(key, "0123456789abcdef") == 64;
}

/**
 * @brief Chỉ nhận đúng mẫu path do mkstemp tạo: prefix cố định và sáu ký tự.
 * Trả 1 hợp lệ, 0 nếu có suffix hoặc separator.
 * @param[in] path đường dẫn tạm.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
static int valid_temp(const char *path) {
    const char *prefix = "storage/tmp/file-";
    if (!path || strncmp(path, prefix, strlen(prefix)) != 0) {
        return 0;
    }
    const char *suffix = path + strlen(prefix);
    if (strlen(suffix) != 6) {
        return 0;
    }
    size_t i = 0;
    while (i < 6) {
        char ch = suffix[i++];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Chuyển temp đã đóng sang blob, không ghi đè blob sẵn có.
 * temp_path phải do storage_make_temp trả; trả OK/BAD_REQUEST/CONFLICT/IO_ERROR.
 * @param[in] temp_path đường dẫn file tạm.
 * @param[in] key storage key do server tạo.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_commit_temp(const char *temp_path, const char *key) {
    if (!valid_temp(temp_path) || !valid_key(key)) {
        return BAD_REQUEST;
    }
    char dest[96];
    snprintf(dest, sizeof(dest), "storage/blobs/%s.bin", key);
    struct stat st;
    if (stat(dest, &st) == 0) {
        return CONFLICT;
    }
    if (errno != ENOENT) {
        return IO_ERROR;
    }
    /* link tạo tên mới theo kiểu không ghi đè; temp và blob cùng filesystem. */
    if (link(temp_path, dest) != 0) {
        return errno == EEXIST ? CONFLICT : IO_ERROR;
    }
    if (unlink(temp_path) != 0) {
        unlink(dest);
        return IO_ERROR;
    }
    return RESULT_OK;
}

/**
 * @brief Xóa blob theo key server sinh; ENOENT báo NOT_FOUND.
 * @param[in] key storage key do server tạo.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_remove_blob(const char *key) {
    if (!valid_key(key)) {
        return BAD_REQUEST;
    }
    char path[96];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return errno == ENOENT ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Xóa temp theo path do server sinh; caller đã đóng FILE*.
 * Trả OK/NOT_FOUND/BAD_REQUEST/IO_ERROR.
 * @param[in] path đường dẫn tạm.
 * @return Kết quả và các trường hợp lỗi được mô tả ở trên.
 */
Result storage_remove_temp(const char *path) {
    if (!valid_temp(path)) {
        return BAD_REQUEST;
    }
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return errno == ENOENT ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Mở blob đã commit để COPY hoặc DOWNLOAD đọc tuần tự.
 * @param[in] storage_key Chuỗi 64 ký tự hex do server tạo.
 * @param[out] out FILE* chỉ đọc; caller đóng bằng fclose khi thành công.
 * @return RESULT_OK, BAD_REQUEST nếu tham số sai, NOT_FOUND nếu blob vắng,
 *         IO_ERROR nếu fopen gặp lỗi khác.
 */
Result storage_open_blob(const char *storage_key, FILE **out) {
    if (!valid_key(storage_key) || out == NULL) {
        return BAD_REQUEST;
    }
    *out = NULL;
    char path[96];
    snprintf(path, sizeof(path), "storage/blobs/%s.bin", storage_key);
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return errno == ENOENT ? NOT_FOUND : IO_ERROR;
    }
    *out = file;
    return RESULT_OK;
}

/**
 * @brief Chuyển blob vào trash trước khi xóa metadata.
 * @param[in] key Storage key server tạo.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND hoặc IO_ERROR.
 */
Result storage_trash_blob(const char *key) {
    if (!valid_key(key)) {
        return BAD_REQUEST;
    }
    char source[96], target[96];
    snprintf(source, sizeof(source), "storage/blobs/%s.bin", key);
    snprintf(target, sizeof(target), "storage/trash/%s.bin", key);
    struct stat existing;
    if (stat(target, &existing) == 0) {
        return CONFLICT;
    }
    if (errno != ENOENT) {
        return IO_ERROR;
    }
    if (rename(source, target) == 0) {
        return RESULT_OK;
    }
    return errno == ENOENT ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Phục hồi blob từ trash khi transaction xóa metadata thất bại.
 * @param[in] key Storage key server tạo.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND hoặc IO_ERROR.
 */
Result storage_restore_blob(const char *key) {
    if (!valid_key(key)) {
        return BAD_REQUEST;
    }
    char source[96], target[96];
    snprintf(source, sizeof(source), "storage/trash/%s.bin", key);
    snprintf(target, sizeof(target), "storage/blobs/%s.bin", key);
    struct stat existing;
    if (stat(target, &existing) == 0) {
        return CONFLICT;
    }
    if (errno != ENOENT) {
        return IO_ERROR;
    }
    if (rename(source, target) == 0) {
        return RESULT_OK;
    }
    return errno == ENOENT ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Dọn blob đã xóa logic khỏi trash.
 * @param[in] key Storage key server tạo.
 * @return RESULT_OK, BAD_REQUEST, NOT_FOUND hoặc IO_ERROR.
 */
Result storage_remove_trash(const char *key) {
    if (!valid_key(key)) {
        return BAD_REQUEST;
    }
    char path[96];
    snprintf(path, sizeof(path), "storage/trash/%s.bin", key);
    if (unlink(path) == 0) {
        return RESULT_OK;
    }
    return errno == ENOENT ? NOT_FOUND : IO_ERROR;
}

/**
 * @brief Đối chiếu trash với SQLite trước khi server nhận client.
 * Metadata còn thì phục hồi blob; metadata đã xóa thì dọn trash.
 * @return RESULT_OK khi toàn bộ mục được xử lý, IO_ERROR nếu có mục mâu thuẫn
 *         hoặc lỗi filesystem/SQLite. Server không nên nhận client khi lỗi.
 */
Result storage_recover_trash(void) {
    DIR *directory = opendir("storage/trash");
    if (!directory) {
        return IO_ERROR;
    }
    Result result = RESULT_OK;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        size_t length = strlen(entry->d_name);
        if (length == 1 && entry->d_name[0] == '.') {
            continue;
        }
        if (length == 2 && strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (length != 68 || strcmp(entry->d_name + 64, ".bin") != 0) {
            result = IO_ERROR;
            break;
        }
        char key[65];
        memcpy(key, entry->d_name, 64);
        key[64] = '\0';
        if (!valid_key(key)) {
            result = IO_ERROR;
            break;
        }
        sqlite3_stmt *statement = NULL;
        if (sqlite3_prepare_v2(db_handle(), "SELECT 1 FROM resources WHERE storage_key=?", -1,
                               &statement, NULL) != SQLITE_OK) {
            result = IO_ERROR;
            break;
        }
        sqlite3_bind_text(statement, 1, key, -1, SQLITE_TRANSIENT);
        int step = sqlite3_step(statement);
        sqlite3_finalize(statement);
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
