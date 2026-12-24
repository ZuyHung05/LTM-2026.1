#ifndef JSON_ARGS_H
#define JSON_ARGS_H

#include <cjson/cJSON.h>
#include <stdint.h>

/* Đọc ID số nguyên dương (>= 1) từ phần tử JSON; trả 1 nếu hợp lệ. */
int json_id(const cJSON *item, int64_t *out);
/* Đọc ID tùy chọn theo khóa trong args; thiếu thì dùng fallback. */
int optional_id(const cJSON *args, const char *key, int64_t fallback, int64_t *out);
/* Đọc cặp tham số phân trang limit (1..max_limit) và after_id (>= 0). */
int page_args(const cJSON *args, int default_limit, int max_limit, int *limit,
              int64_t *after_id);
/* Ghi trường next_after_id (số dương hoặc null) vào object JSON kết quả. */
void add_next_cursor(cJSON *data, int64_t next);

#endif
