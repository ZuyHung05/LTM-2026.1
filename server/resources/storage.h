#ifndef STORAGE_H
#define STORAGE_H
#include "../protocol/types.h"
#include <stddef.h>
#include <stdio.h>

/* Tạo 3 thư mục runtime: storage, storage/tmp, storage/blobs. */
Result storage_init(void);
/* Sinh key hex 64 ký tự ngẫu nhiên (out cần 65 byte). */
Result storage_new_key(char out[65]);
/* Tạo file tạm trong storage/tmp/ và mở FILE* ghi/đọc (caller tự fclose). */
Result storage_make_temp(char *path, size_t capacity, FILE **out);
/* Đổi tên file tạm sang storage/blobs/<key>.bin. */
Result storage_commit_temp(const char *temp_path, const char *storage_key);
/* Mở file blob trong storage/blobs/<key>.bin để đọc (caller tự fclose). */
Result storage_open_blob(const char *storage_key, FILE **out);
/* Xóa file blob trong storage/blobs/<key>.bin. */
Result storage_remove_blob(const char *storage_key);
/* Xóa file tạm trong storage/tmp/. */
Result storage_remove_temp(const char *path);

#endif
