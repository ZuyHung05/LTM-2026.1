#ifndef STORAGE_H
#define STORAGE_H
#include "../protocol/types.h"
#include <stddef.h>
#include <stdio.h>
/* Tạo temp; ghi path vào buffer capacity, FILE* do caller đóng; trả Result. */
Result storage_make_temp(char *path, size_t capacity, FILE **out);
/* Chuyển temp_path sang blob theo key server tạo; trả Result, chuỗi mượn. */
Result storage_commit_temp(const char *temp_path, const char *storage_key);
/* Xóa blob theo key mượn; trả Result. Không nhận path do client cung cấp. */
Result storage_remove_blob(const char *storage_key);
/* Tạo thư mục runtime; trả Result. */
Result storage_init(void);
/* Sinh key hex 32 byte ngẫu nhiên, out cần 65 byte. */
Result storage_new_key(char out[65]);
/* Xóa temp thuộc server; trả Result. */
Result storage_remove_temp(const char *path);
/** Mở blob bằng storage key; caller đóng FILE* khi thành công. */
Result storage_open_blob(const char *storage_key, FILE **out);
Result storage_trash_blob(const char *key);
Result storage_restore_blob(const char *key);
Result storage_remove_trash(const char *key);
Result storage_recover_trash(void);
#endif
